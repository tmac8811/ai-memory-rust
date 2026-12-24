import copy
import json
import pathlib
import sys
import threading
import tempfile
import sqlite3
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from bridge import Bridge, Handler, decode_fields
from test_approval_queue import FakeBackend


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()
        self.bridge = Bridge({"owner_id": 42, "telegram_token": "fake:tg", "gateway_proxy_token": "fake:proxy",
                              "bridge_hook_token": "hook", "policy_endpoint": "http://localhost:1",
                              "policy_hook_token": "policy", "policy_approve_token": "approve"})
        self.sent = []
        self.bridge.queue.evaluate = self.backend.evaluate
        self.bridge.queue.approve = self.backend.approve
        self.bridge.tg = self.tg
        self.threads = []

    def tg(self, method, body):
        self.sent.append((method, copy.deepcopy(body)))
        if method == "sendMessage":
            return {"message_id": len(self.sent), "chat": {"id": 42}}
        return True

    def tearDown(self):
        for r in self.bridge.queue.pending_for_owner():
            self.bridge.queue.resolve(r["id"], 42, r["chat_id"], r["message_id"], "reject")
        for t in self.threads:
            t.join(2)
            self.assertFalse(t.is_alive())

    def pending(self, target):
        out = {}
        n = len(self.bridge.queue.pending_for_owner()) + 1
        t = threading.Thread(target=lambda: out.setdefault("result", self.bridge.queue.submit(
            {"session_id": "same", "tool_name": "write_file", "cwd": "/tmp", "tool_input": {"path": target}})))
        self.threads.append(t)
        t.start()
        for _ in range(100):
            records = self.bridge.queue.pending_for_owner()
            if len(records) >= n and all(r["message_id"] for r in records):
                return next(r for r in records if r["snapshot"]["tool_input"]["path"] == target), out
            threading.Event().wait(.01)
        self.fail("notice not ready")

    def click(self, record, choice="a", user=42, message_id=None):
        return self.bridge.handle_update({"callback_query": {"id": "trusted-update-id", "from": {"id": user},
                    "message": {"message_id": message_id or record["message_id"], "chat": {"id": 42}},
                    "data": f"ha:{choice}:{record['id']}"}})

    def command(self, text="/approve", user=42, message_id=1000):
        return self.bridge.handle_update({"message": {"message_id": message_id, "text": text,
                                                      "from": {"id": user}, "chat": {"id": 42}}})

    def test_button_only_corresponding_request_and_repeat(self):
        a, ao = self.pending("/one")
        b, bo = self.pending("/two")
        self.click(b)
        self.assertEqual(len(self.backend.approve_calls), 1)
        self.assertEqual([r["id"] for r in self.bridge.queue.pending_for_owner()], [a["id"]])
        self.click(b)
        self.assertEqual(len(self.backend.approve_calls), 1)
        self.click(a, "d")
        for t in self.threads:
            t.join(2)
        self.assertEqual(bo["result"]["action"], "allow")
        self.assertEqual(ao["result"]["action"], "block")
        notice = self.sent[0][1]
        self.assertIn("/one", notice["text"])
        self.assertIn("原因", notice["text"])
        self.assertNotIn("确认操作", notice["text"])

    def test_button_acknowledges_before_backend_and_keeps_visible_outcome(self):
        record, out = self.pending("/one")
        approve = self.bridge.queue.approve
        def check_early_ack(session, code):
            self.assertEqual(self.sent[-1][0], "answerCallbackQuery")
            return approve(session, code)
        self.bridge.queue.approve = check_early_ack
        self.click(record)
        self.threads[0].join(2)
        self.assertEqual(out["result"]["action"], "allow")
        self.assertTrue(any(method == "sendMessage" and body["text"] == "已允许这一次"
                            for method, body in self.sent))

    def test_ui_ack_failure_does_not_skip_account_and_expiry_checks(self):
        record, out = self.pending("/one")
        tg = self.bridge.tg
        def reject_ack(method, body):
            if method == "answerCallbackQuery":
                raise urllib.error.HTTPError("redacted", 400, "old callback", {}, None)
            return tg(method, body)
        self.bridge.tg = reject_ack
        self.click(record, user=43)
        self.assertEqual(self.backend.approve_calls, [])
        self.click(record)
        self.threads[0].join(2)
        self.assertEqual(out["result"]["action"], "allow")
        calls = len(self.backend.approve_calls)
        self.click(record)
        self.assertEqual(len(self.backend.approve_calls), calls)
        self.assertIn("请求无效", self.sent[-2][1]["text"])

    def test_approve_single_and_stale_command(self):
        a, out = self.pending("/one")
        self.command(message_id=a["message_id"]-1)
        self.assertEqual(self.backend.approve_calls, [])
        self.command()
        self.threads[0].join(2)
        self.assertEqual(out["result"]["action"], "allow")

    def test_approve_multiple_list_select_details_then_allow(self):
        a, ao = self.pending("/one")
        b, bo = self.pending("/two")
        self.command()
        self.assertEqual(self.backend.approve_calls, [])
        list_anchor = next(iter(self.bridge.choice_messages))
        self.click(b, "s", message_id=list_anchor[1])
        self.assertEqual(self.backend.approve_calls, [])
        self.assertIn("/two", next(body["text"] for method, body in reversed(self.sent) if method == "sendMessage"))
        detail_anchor = [key for key, ids in self.bridge.choice_messages.items() if ids == {b["id"]}][0]
        self.click(b, message_id=detail_anchor[1])
        self.assertEqual(len(self.backend.approve_calls), 1)
        self.assertEqual([r["id"] for r in self.bridge.queue.pending_for_owner()], [a["id"]])

    def test_other_account_and_longterm_commands_cannot_approve(self):
        a, out = self.pending("/one")
        self.click(a, user=43)
        self.command(user=43)
        for command in ("/approve all", "/approve session", "/approve always"):
            self.command(command)
        self.assertEqual(self.backend.approve_calls, [])
        self.assertEqual(len(self.bridge.queue.pending_for_owner()), 1)

    def test_expired_button_never_approves(self):
        now = [100.0]
        self.bridge.queue.clock = lambda: now[0]
        a, out = self.pending("/one")
        now[0] = 1000.0
        self.click(a)
        self.threads[0].join(2)
        self.assertEqual(self.backend.approve_calls, [])
        self.assertEqual(out["result"]["action"], "block")

    def test_ordinary_messages_continue_to_hermes(self):
        self.assertFalse(self.bridge.handle_update({"message": {"text": "hello"}}))
        self.assertFalse(self.bridge.handle_update({"callback_query": {"data": "mp:model"}}))
        self.assertEqual(self.sent, [])

    def test_poll_startup_uses_immediate_check_before_long_poll(self):
        timeouts = []
        def poll(method, body):
            self.assertEqual(method, "getUpdates")
            self.assertIn("callback_query", body["allowed_updates"])
            timeouts.append(body["timeout"])
            if len(timeouts) == 2:
                self.bridge.stopping.set()
            return []
        self.bridge.tg = poll
        self.bridge.poll()
        self.assertEqual(timeouts, [0, 25])
        self.assertTrue(self.bridge.polling_ready)

    def test_restart_preserves_unacknowledged_ordinary_updates(self):
        with tempfile.TemporaryDirectory() as directory:
            config = dict(self.bridge.config, update_spool=directory+"/updates.sqlite3")
            first = Bridge(config)
            def poll(method, body):
                first.stopping.set()
                return [{"update_id": 10, "message": {"text": "ordinary message"}}]
            first.tg = poll
            first.poll()
            first.spool.close()
            second = Bridge(config)
            self.assertEqual(second.poll_offset, 11)
            self.assertEqual(second.gateway_updates(0, 0)[0]["update_id"], 10)
            self.assertEqual(second.gateway_updates(11, 0), [])
            second.spool.close()
            third = Bridge(config)
            self.assertEqual(third.gateway_updates(0, 0), [])
            self.assertEqual(third.poll_offset, 11)
            third.spool.close()

    def test_disk_failure_cannot_ack_or_publish_unsaved_update(self):
        for failure in ("insert", "commit"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                config = dict(self.bridge.config, update_spool=directory+"/updates.sqlite3")
                target = Bridge(config)
                db = target.spool
                class FailOnce:
                    failed = False
                    def __enter__(self):
                        db.__enter__()
                        return self
                    def execute(self, sql, args):
                        if failure == "insert" and not self.failed and sql.startswith("INSERT OR IGNORE"):
                            self.failed = True
                            raise sqlite3.OperationalError("simulated disk error")
                        return db.execute(sql, args)
                    def __exit__(self, typ, value, trace):
                        if failure == "commit" and typ is None and not self.failed:
                            self.failed = True
                            db.rollback()
                            raise sqlite3.OperationalError("simulated commit error")
                        return db.__exit__(typ, value, trace)
                target.spool = FailOnce()
                offsets = []
                def poll(method, body):
                    offsets.append(body["offset"])
                    if len(offsets) == 2:
                        self.assertEqual(list(target.updates), [])
                        target.stopping.set()
                    return [{"update_id": 10, "message": {"text": "must survive"}}]
                target.tg = poll
                target.stopping.wait = lambda _: None
                target.poll()
                self.assertEqual(offsets, [0, 0])
                self.assertEqual(target.poll_offset, 11)
                db.close()
                restarted = Bridge(config)
                self.assertEqual(restarted.gateway_updates(0, 0)[0]["update_id"], 10)
                restarted.spool.close()

    def test_preview_redacts_and_html_escapes(self):
        text = self.bridge.preview({"tool_input": {"api_key": "private", "command": "password=private <tag>"}})
        self.assertNotIn("private", text)

    def test_http_hook_auth_no_approval_injection_and_poll_ack(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.bridge = self.bridge
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}"
        def post(path, data, token=None):
            request = urllib.request.Request(base+path, json.dumps(data).encode(), {"Content-Type": "application/json"})
            if token:
                request.add_header("Authorization", "Bearer " + token)
            try:
                with urllib.request.urlopen(request, timeout=2) as response:
                    return response.status, json.load(response)
            except urllib.error.HTTPError as error:
                return error.code, json.load(error)
        try:
            self.assertEqual(post("/hook", {})[0], 401)
            self.assertEqual(post("/approve", {"user_id": 42})[0], 404)
            self.assertEqual(post("/botfake:proxy/setWebhook", {})[0], 403)
            self.assertEqual(post("/botfake:proxy/deleteWebhook", {})[1]["result"], True)
            self.bridge.queue.evaluate = lambda _: {"action": "allow"}
            self.assertEqual(post("/hook", {"hook_event_name": "pre_tool_call"}, "hook")[1]["action"], "allow")
            self.bridge.updates.extend([{"update_id": 10}, {"update_id": 11}])
            self.assertEqual(post("/botfake:proxy/getUpdates", {"offset": 11})[1]["result"], [{"update_id": 11}])
            self.bridge.protected_messages.add((42, 77))
            self.assertEqual(post("/botfake:proxy/editMessageText", {"chat_id": 42, "message_id": 77})[0], 403)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)

    def test_form_decoding_for_ptb(self):
        self.assertEqual(decode_fields(b"offset=2&timeout=0", "application/x-www-form-urlencoded"),
                         {"offset": "2", "timeout": "0"})
        body = b'--boundary\r\nContent-Disposition: form-data; name="offset"\r\n\r\n2\r\n--boundary--\r\n'
        self.assertEqual(decode_fields(body, "multipart/form-data; boundary=boundary"), {"offset": "2"})


if __name__ == "__main__":
    unittest.main()
