#!/usr/bin/env python3
"""Exercise real Rust HTTP/MCP + Python approval queue using disposable state.

No production endpoints, Telegram calls, or real memory writes. On SG, pass
--policy-only --cli <binary> --bridge-dir <staged bridge directory>.
"""
import argparse
import concurrent.futures
from contextlib import contextmanager
import http.server
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
TOKEN = 'isolated-hook-test'
APPROVE_TOKEN = 'isolated-approval-test'


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def request(base, path, payload=None, token=TOKEN):
    headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}
    req = urllib.request.Request(base + path, headers=headers,
        data=json.dumps(payload).encode() if payload is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            body = json.load(error)
        except ValueError:
            body = {}
        return error.code, body


def wait_ready(base, process):
    for _ in range(100):
        if process.poll() is not None:
            raise RuntimeError('isolated service exited before readiness')
        try:
            if request(base, '/healthz')[0] == 200:
                return
        except (OSError, ValueError):
            pass
        time.sleep(.05)
    raise RuntimeError('isolated service readiness timed out')


@contextmanager
def service(command, directory, overrides):
    env = {**os.environ, 'AGENT_HOOKD_API_TOKEN': TOKEN, 'MEMORY_API_TOKEN': TOKEN,
        'AGENT_HOOKD_APPROVE_TOKEN': APPROVE_TOKEN, 'AGENT_HOOKD_POLICY_PROFILE': 'hermes_guard',
        'AGENT_HOOKD_COMMAND_RISK_MODE': 'conservative', 'AGENT_HOOKD_RISK_AUDIT_ENABLED': 'false',
        'AGENT_HOOKD_HOST_HOME': '/home/hermes', 'AGENT_HOOKD_HERMES_HOME': '/home/hermes/.hermes',
        'AGENT_HOOKD_STATE_DIR': str(directory / 'state'), 'SYNC_OUTPUT_DIR': str(directory / 'sync'),
        'SYNC_STATE_PATH': str(directory / 'sync-state.json'), 'SYNC_ENABLED': 'false',
        'AGENT_HOOKD_RISK_AUDIT_DIR': str(directory / 'audit'), **overrides}
    with (directory / 'service.log').open('w') as log:
        process = subprocess.Popen(command, cwd=directory, env=env, stdout=log, stderr=log)
        try:
            yield process, env
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def policy_tests(cli, bridge_dir, directory):
    spec = importlib.util.spec_from_file_location('approval_queue', bridge_dir / 'approval_queue.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    chosen = port()
    base = f'http://127.0.0.1:{chosen}'
    cli_version = subprocess.run(
        [str(cli), '--version'], check=True, capture_output=True, text=True, timeout=10
    ).stdout.strip().split()[-1]
    with service([str(cli), 'serve', '--policy-only', '--host', '127.0.0.1', '--port', str(chosen)], directory, {}) as (process, _):
        wait_ready(base, process)
        h_status, h_data = request(base, '/healthz')
        assert h_status == 200 and h_data.get('service') == 'agent-hookd-policy', f'unexpected health: {h_data}'
        assert h_data.get('buildId') == cli_version, f"buildId mismatch: {h_data.get('buildId')} != {cli_version}"
        def payload(command, session='independent'):
            return {'tool_name': 'terminal', 'tool_input': {'command': command}, 'session_id': session, 'cwd': '/tmp'}
        def evaluate(item):
            status, data = request(base, '/hermes/pre-tool', item)
            assert status == 200
            return data
        def approve(session, code):
            status, data = request(base, '/approve', {'source': 'hermes', 'session_id': session, 'code': code}, APPROVE_TOKEN)
            return status == 200 and data.get('status') == 'ok'
        first = payload('cat ~/.ssh/config')
        second = payload('head ~/.ssh/config')
        a = evaluate(first)['metadata']['agentHookdApproval']
        b = evaluate(second)['metadata']['agentHookdApproval']
        assert a == evaluate(first)['metadata']['agentHookdApproval'], 'retry changed pending request'
        assert a['code'] != b['code']
        assert approve('independent', b['code']) and approve('independent', a['code'])
        assert evaluate(first)['action'] == 'allow'
        assert evaluate(second)['action'] == 'allow'
        assert evaluate(first)['action'] == 'block', 'grant reused'
        assert not approve('independent', a['code']), 'consumed code accepted'
        assert evaluate(payload('echo harmless'))['action'] == 'allow'

        for tool, args in [
            ('terminal', {'command': 'python3 -c "from pathlib import Path; p=Path(\'/tmp/synthetic/.env\'); p.write_text(\'AFTER\')"'}),
            ('execute_code', {'code': "from pathlib import Path; p=Path('/tmp/synthetic/.env'); p.write_text('AFTER')"}),
        ]:
            item = {'tool_name': tool, 'tool_input': args, 'session_id': 'python-' + tool, 'cwd': '/tmp'}
            pending = evaluate(item)
            assert pending['action'] == 'block' and '敏感配置' in pending['message']
            code = pending['metadata']['agentHookdApproval']['code']
            assert approve(item['session_id'], code)
            assert evaluate(item)['action'] == 'allow'
            assert evaluate(item)['action'] == 'block', 'Python approval was reusable'

        notices = []
        def notice(record):
            notices.append(record)
            return 900, len(notices)
        queue = module.ApprovalQueue(42, evaluate, approve, notice, ttl_seconds=8)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(queue.submit, payload(c, 'bridge')) for c in ('cat ~/.ssh/config', 'head ~/.ssh/config')]
            deadline = time.monotonic() + 5
            while len(queue.pending_for_owner()) != 2 and time.monotonic() < deadline:
                time.sleep(.02)
            pending = queue.pending_for_owner()
            assert len(pending) == 2, 'bridge did not present both approvals'
            for item in reversed(pending):
                assert queue.resolve(item['id'], 42, item['chat_id'], item['message_id'], 'approve') == 'approved'
            assert all(f.result(timeout=2)['action'] == 'allow' for f in futures)
            assert not queue.pending_for_owner()
        assert all('确认操作 ' not in item['reason'] for item in notices)
    return ['HTTP pending reuse', 'independent approvals', 'single-use consume', 'Hermes terminal and execute_code Python config confirmation', 'Rust policy + Python bridge out-of-order approval']


def memory_tests(server, mcp, directory):
    searches = []
    class Backend(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def reply(self, body):
            encoded = json.dumps(body).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
        def do_GET(self):
            self.reply({'result': {'points_count': 2}, 'status': 'ok'})
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            if self.path == '/api/embed':
                vector = [0.0, 1.0] if body['input'] == 'ocean salinity' else [0.5, 0.5]
                self.reply({'embeddings': [vector]})
                return
            if self.path.endswith('/points/search'):
                searches.append(body)
                rows = [(.99, '# Core Memory'), (.49, 'Unrelated notes')]
                if body['vector'] == [0.5, 0.5]:
                    rows.extend([(.48, 'Docker service alpha uses port 37241'),
                                 (.47, 'Docker service alpha uses port 37241')])
                self.reply({'result': [
                    {'score': score, 'payload': {'text': text, 'project': 'global-preferences',
                     'source': str(directory / 'sync/core/current.md')}}
                    for score, text in rows[:body['limit']]
                ]})
                return
            self.send_error(400)
    backend = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Backend)
    worker = threading.Thread(target=backend.serve_forever, daemon=True)
    worker.start()
    chosen = port()
    base = f'http://127.0.0.1:{chosen}'
    upstream = f'http://127.0.0.1:{backend.server_port}'
    try:
        with service([str(server)], directory, {
            'AGENT_HOOKD_HOST': '127.0.0.1',
            'AGENT_HOOKD_PORT': str(chosen),
            'AGENT_HOOKD_POLICY_PROFILE': 'local_minimal',
            'QDRANT_URL': upstream,
            'OLLAMA_BASE_URL': upstream,
            'VECTOR_SIZE': '2',
            'COLLECTION': 'isolated-experience',
        }) as (process, env):
            wait_ready(base, process)
            status, result = request(base, '/search', {'query': 'Docker alpha configuration', 'limit': 1})
            assert status == 200 and result.get('degraded') is False
            assert [m['text'] for m in result['matches']] == ['Docker service alpha uses port 37241']
            assert searches[-1]['limit'] >= 3, 'limit applied before reranking'
            status_ocean, ocean = request(base, '/search', {'query': 'ocean salinity'})
            assert status_ocean == 200 and ocean['matches'] == []
            assert request(base, '/desktop/before-send', {})[0] == 404
            assert request(base, '/events', {})[0] == 404
            assert request(base, '/claude/pre-tool', {})[0] == 404
            assert request(base, '/ingest/remember', {})[0] == 404
            status, result = request(base, '/opencode/tool-before', {'sessionID': 'opencode-probe', 'tool': 'bash', 'args': {'command': 'cat ~/.ssh/config'}, 'cwd': str(directory)})
            assert status == 200 and result['action'] == 'allow', 'LocalMinimal should allow ~/.ssh/config'
            status, result = request(base, '/opencode/tool-before', {'sessionID': 'opencode-probe', 'tool': 'bash', 'args': {'command': 'rm -rf /'}, 'cwd': str(directory)})
            assert status == 200 and result['action'] == 'block', 'LocalMinimal must block rm -rf /'
            status, result = request(base, '/codex/user-prompt', {'session_id': 'retrieval-probe', 'prompt': 'Docker alpha configuration', 'cwd': str(directory)})
            assert status == 200
            assert len(searches) == 3, 'automatic prompt retrieval was not exercised'
            messages = [
                {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2024-11-05'}},
                {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'},
                {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call', 'params': {'name': 'memory_search', 'arguments': {'query': 'Docker alpha configuration'}}},
                {'jsonrpc': '2.0', 'id': 4, 'method': 'tools/call', 'params': {'name': 'memory_search', 'arguments': {'query': 'ocean salinity'}}},
                {'jsonrpc': '2.0', 'id': 5, 'method': 'tools/call', 'params': {'name': 'memory_search', 'arguments': {'query': '检查密码验证逻辑'}}},
            ]
            output = subprocess.run([str(mcp)], input=''.join(json.dumps(m) + '\n' for m in messages), text=True, capture_output=True, check=True, timeout=15, cwd=directory, env={**env, 'MEMORY_API_URL': base}).stdout
            replies = {r['id']: r for r in map(json.loads, output.splitlines()) if 'id' in r}
            tool_names = {t['name'] for t in replies[2]['result']['tools']}
            assert tool_names == {'memory_search', 'memory_add', 'memory_consolidate'}, f'unexpected tools: {tool_names}'
            assert 'error' not in replies[3] and not replies[3]['result'].get('isError')
            hits = replies[3]['result']['content'][0]['text']
            assert hits.count('37241') == 1 and 'Core Memory' not in hits and 'Unrelated notes' not in hits
            assert 'No global memory matches' in replies[4]['result']['content'][0]['text']
            assert not replies[5]['result'].get('isError'), 'short Chinese query must not be false-positived'
            assert len(searches) == 6
    finally:
        backend.shutdown()
        backend.server_close()
        worker.join(timeout=3)
    return ['API + automatic prompt + MCP global recall', 'LocalMinimal + dead route removal', '3-tool MCP without repo_map']


def standalone_guard_tests(guard, directory):
    help_run = subprocess.run([str(guard), '--help'], capture_output=True, text=True, timeout=10)
    assert help_run.returncode == 0 and 'Usage: hermes-guard' in help_run.stdout and not help_run.stderr, (
        f'unexpected --help output: rc={help_run.returncode} out={help_run.stdout!r} err={help_run.stderr!r}'
    )
    guard_version = subprocess.run(
        [str(guard), '--version'], check=True, capture_output=True, text=True, timeout=10
    ).stdout.strip().split()[-1]

    unreadable = directory / 'unreadable-guard.env'
    unreadable.write_text('AGENT_HOOKD_API_TOKEN=never-loaded\n', encoding='utf-8')
    os.chmod(unreadable, 0o000)
    try:
        if os.geteuid() != 0:
            bad = subprocess.run(
                [str(guard), '--env-file', str(unreadable), '--healthcheck'],
                capture_output=True, text=True, timeout=10,
            )
            assert bad.returncode != 0, 'unreadable --env-file must fail closed'
    finally:
        os.chmod(unreadable, 0o600)

    env_file = directory / 'guard.env'
    env_file.write_text(
        f'AGENT_HOOKD_API_TOKEN={TOKEN}\n'
        f'AGENT_HOOKD_APPROVE_TOKEN={APPROVE_TOKEN}\n'
        'AGENT_HOOKD_POLICY_PROFILE=local_minimal\n'
        'AGENT_HOOKD_COMMAND_RISK=conservative\n'
        'AGENT_HOOKD_RISK_AUDIT_ENABLED=false\n'
        'AGENT_HOOKD_HOST_HOME=/home/hermes\n'
        'AGENT_HOOKD_HERMES_HOME=/home/hermes/.hermes\n',
        encoding='utf-8',
    )
    chosen = port()
    base = f'http://127.0.0.1:{chosen}'
    clean_env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin')}
    with (directory / 'guard.log').open('w') as log:
        process = subprocess.Popen(
            [str(guard), f'--env-file={env_file}', '--host=127.0.0.1', f'--port={chosen}'],
            cwd=directory, env=clean_env, stdout=log, stderr=log,
        )
        try:
            wait_ready(base, process)
            hc = subprocess.run(
                [str(guard), '--host', '127.0.0.1', '--port', str(chosen), '--healthcheck'],
                capture_output=True, text=True, timeout=10,
            )
            assert hc.returncode == 0, f'standalone hermes-guard --healthcheck failed: {hc.stderr}'
            h_status, h_data = request(base, '/healthz')
            assert h_status == 200 and h_data.get('service') == 'agent-hookd-policy'
            assert h_data.get('buildId') == guard_version, f"guard buildId mismatch: {h_data.get('buildId')} != {guard_version}"
            s1, r1 = request(base, '/hermes/pre-tool', {
                'tool_name': 'terminal', 'tool_input': {'command': 'cat ~/.ssh/config'},
                'session_id': 'standalone-guard', 'cwd': '/tmp',
            })
            assert s1 == 200 and r1['action'] == 'block' and 'agentHookdApproval' in r1.get('metadata', {})
            s2, r2 = request(base, '/hermes/pre-tool', {
                'tool_name': 'terminal', 'tool_input': {'command': 'echo harmless'},
                'session_id': 'standalone-guard', 'cwd': '/tmp',
            })
            assert s2 == 200 and r2['action'] == 'allow'
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    return ['standalone hermes-guard (--env-file, --healthcheck, buildId, non-downgrade)']


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--cli', type=Path, default=ROOT / 'target/release/agent-hook-cli')
    parser.add_argument('--guard', type=Path, default=None)
    parser.add_argument('--server', type=Path, default=ROOT / 'target/release/memory-server')
    parser.add_argument('--mcp', type=Path, default=ROOT / 'target/release/memory-mcp')
    parser.add_argument('--bridge-dir', type=Path, default=ROOT / 'deploy/hermes-bridge')
    parser.add_argument('--policy-only', action='store_true')
    args = parser.parse_args()
    default_guard = ROOT / 'target/release/hermes-guard'
    guard_path = args.guard.resolve() if args.guard else (default_guard.resolve() if not args.policy_only and default_guard.is_file() else None)
    with tempfile.TemporaryDirectory(prefix='memory-experience-') as temporary:
        directory = Path(temporary)
        checks = policy_tests(args.cli.resolve(), args.bridge_dir.resolve(), directory)
        if guard_path is not None:
            checks += standalone_guard_tests(guard_path, directory)
        if not args.policy_only:
            checks += memory_tests(args.server.resolve(), args.mcp.resolve(), directory)
    print(json.dumps({'passed': checks, 'isolated': True}))


if __name__ == '__main__':
    main()
