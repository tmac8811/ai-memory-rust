#!/usr/bin/env python3
"""Hermes-only trusted TG ingress and one-shot approval transport.

The real Telegram bot credential and policy approval credential belong to this
service. Hermes uses a local Bot API proxy with a separate, non-privileged token.
Only updates fetched directly from Telegram may drive an approval decision.
"""
import copy
import hmac
import html
import json
import os
import re
import shutil
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from email import policy
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from approval_queue import ApprovalQueue


MAX_CONTROL_REQUEST_BYTES = 20_000_000
# The public Bot API accepts single media files up to 50 MB. Leave room for
# multipart metadata without increasing hook/ordinary API payload limits.
MAX_MEDIA_REQUEST_BYTES = 51 * 1024 * 1024
MEDIA_UPLOAD_METHODS = frozenset({"sendPhoto", "sendDocument", "sendAudio", "sendVoice",
                                  "sendVideo", "sendAnimation", "sendMediaGroup", "sendSticker"})


def request_json(url, body, token=None, timeout=10):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, json.dumps(body).encode(), headers)
    # Do not log urllib exceptions: Telegram URLs contain a bot credential.
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def decode_fields(body, content_type):
    if "application/json" in content_type:
        value = json.loads(body or b"{}")
        if not isinstance(value, dict):
            raise ValueError("expected object")
        return value
    if content_type.startswith("multipart/form-data"):
        envelope = b"Content-Type: " + content_type.encode() + b"\r\nMIME-Version: 1.0\r\n\r\n" + body
        message = BytesParser(policy=policy.default).parsebytes(envelope)
        return {part.get_param("name", header="content-disposition"):
                part.get_payload(decode=True).decode("utf-8")
                for part in message.iter_parts()
                if part.get_param("name", header="content-disposition") and not part.get_filename()}
    return {key: values[-1] for key, values in urllib.parse.parse_qs(body.decode()).items()}


class Bridge:
    def __init__(self, config):
        self.config = config
        self.owner = int(config["owner_id"])
        self.chat = int(config.get("approval_chat_id", self.owner))
        if self.owner <= 0 or self.chat != self.owner:
            raise ValueError("approval requires the owner's private Telegram chat")
        self.bot_url = "https://api.telegram.org/bot" + config["telegram_token"] + "/"
        self.updates = deque()
        self.update_condition = threading.Condition()
        self.poll_offset = 0
        self.spool = None
        if config.get("update_spool"):
            self.spool = sqlite3.connect(config["update_spool"], check_same_thread=False)
            os.chmod(config["update_spool"], 0o600)
            self.spool.execute("CREATE TABLE IF NOT EXISTS updates (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
            self.spool.execute("CREATE TABLE IF NOT EXISTS cursor (id INTEGER PRIMARY KEY, offset INTEGER NOT NULL)")
            row = self.spool.execute("SELECT offset FROM cursor WHERE id=1").fetchone()
            self.poll_offset = row[0] if row else 0
            self.updates.extend(json.loads(row[0]) for row in self.spool.execute("SELECT payload FROM updates ORDER BY id"))
            self.spool.commit()
        self.stopping = threading.Event()
        self.polling_ready = False
        self.last_poll_error = None
        self.protected_messages = set()
        self.choice_messages = {}
        self.protected_lock = threading.Lock()
        self.queue = ApprovalQueue(self.owner, self.evaluate, self.approve, self.notice,
                                   ttl_seconds=int(config.get("approval_ttl_seconds", 180)))

    def tg(self, method, body):
        try:
            result = request_json(self.bot_url + method, body, timeout=35)
        except Exception as error:
            # Neither exception strings nor Bot API URLs are safe to log.
            kind = f"HTTP{error.code}" if isinstance(error, urllib.error.HTTPError) else type(error).__name__
            print(f"telegram method={method} error={kind}", flush=True)
            raise
        if not result.get("ok"):
            raise RuntimeError("Telegram request failed")
        return result.get("result")

    def evaluate(self, payload):
        return request_json(self.config["policy_endpoint"].rstrip("/") +
                            self.config.get("policy_hook_path", "/hook"), payload,
                            self.config["policy_hook_token"], timeout=5)

    def approve(self, session, code):
        result = request_json(self.config["policy_endpoint"].rstrip("/") + "/approve",
                              {"session_id": session, "code": code},
                              self.config["policy_approve_token"], timeout=5)
        return result.get("status") == "ok"

    @staticmethod
    def preview(payload):
        # Keep the full immutable operation in server memory; disclose bounded,
        # redacted details only in the owner's private chat.
        secret_key = re.compile(r"token|password|secret|authorization|api.?key", re.I)
        def redact(value):
            if isinstance(value, dict):
                return {k: "[redacted]" if secret_key.search(k) else redact(v) for k, v in value.items()}
            if isinstance(value, list):
                return [redact(v) for v in value]
            if isinstance(value, str):
                value = re.sub(r"(?i)((?:password|token|api[_-]?key|secret)\s*[=:]\s*)[^\s;]+",
                               r"\1[redacted]", value)
                return re.sub(r"\b(?:sk-|ghp_)[A-Za-z0-9_-]{8,}\b", "[redacted]", value)
            return value
        return json.dumps(redact(payload.get("tool_input", {})), ensure_ascii=False, indent=2)[:2200]

    def send_text(self, text, buttons=None):
        body = {"chat_id": self.chat, "text": text, "parse_mode": "HTML"}
        if buttons:
            body["reply_markup"] = {"inline_keyboard": buttons}
        result = self.tg("sendMessage", body)
        with self.protected_lock:
            self.protected_messages.add((self.chat, int(result["message_id"])))
        return self.chat, int(result["message_id"])

    def notice(self, record):
        payload = record["snapshot"]
        tool = html.escape(str(payload.get("tool_name", "")))
        cwd = html.escape(str(payload.get("cwd", "")))
        detail = html.escape(self.preview(payload))
        reason = html.escape(record["reason"])
        return self.send_text(
            f"需要一次性审批\n工具：<b>{tool}</b>\n工作目录：{cwd}\n"
            f"操作与目标：<pre>{detail}</pre>\n原因：{reason}\n"
            f"{int(self.config.get('approval_ttl_seconds', 180))} 秒内有效；只批准这条原始操作。",
            [[{"text": "允许这一次", "callback_data": f"ha:a:{record['id']}"},
              {"text": "拒绝", "callback_data": f"ha:d:{record['id']}"}]],
        )

    @staticmethod
    def result_text(result):
        return {"approved": "已允许这一次", "rejected": "已拒绝", "expired": "请求已过期",
                "invalid": "请求无效、已处理或过期", "blocked": "后端仍然拦截，该操作未执行"}.get(result, result)

    def handle_update(self, update):
        query = update.get("callback_query")
        if isinstance(query, dict) and str(query.get("data", "")).startswith("ha:"):
            match = re.fullmatch(r"ha:([ads]):([0-9a-f]{32})", query["data"])
            message = query.get("message") or {}
            chat = message.get("chat") or {}
            caller = query.get("from") or {}
            response = "审批无效或已过期"
            # Acknowledge promptly; policy revalidation can take several seconds.
            try:
                self.tg("answerCallbackQuery", {"callback_query_id": query["id"], "text": "正在检查这条请求"})
            except Exception:
                # This is only a UI acknowledgement. Authentication still uses
                # the direct Telegram update and the queue's account/anchor/TTL
                # checks, even when Telegram rejects an old callback id.
                pass
            if match:
                anchor = (int(chat.get("id", 0)), int(message.get("message_id", 0)))
                current = {r["id"]: r for r in self.queue.pending_for_owner()}
                record = current.get(match[2])
                own = int(caller.get("id", 0)) == self.owner and anchor[0] == self.chat
                allowed_choice = match[2] in self.choice_messages.get(anchor, set())
                if match[1] == "s":
                    if own and allowed_choice and record:
                        new_anchor = self.notice(record)
                        self.choice_messages[new_anchor] = {record["id"]}
                        response = "请查看该操作详情，再选择允许这一次或拒绝"
                else:
                    original_anchor = record["message_id"] if own and allowed_choice and record else anchor[1]
                    response = self.queue.resolve(match[2], int(caller.get("id", 0)),
                                                  anchor[0], original_anchor,
                                                  "approve" if match[1] == "a" else "reject")
            print(f"approval callback outcome={response} pending={bool(record) if match else False}", flush=True)
            if int(caller.get("id", 0)) == self.owner and int(chat.get("id", 0)) == self.chat:
                if not (match and match[1] == "s" and record and own and allowed_choice):
                    self.send_text(html.escape(self.result_text(response)))
                self.tg("editMessageReplyMarkup", {"chat_id": self.chat,
                                                  "message_id": message.get("message_id"),
                                                  "reply_markup": {"inline_keyboard": []}})
            return True
        message = update.get("message") or update.get("edited_message") or {}
        text = message.get("text", "")
        if not re.match(r"^/approve(?:@[A-Za-z0-9_]+)?(?:\s|$)", text, re.I):
            return False
        caller = message.get("from") or {}
        chat = message.get("chat") or {}
        # Unauthorized commands are consumed without touching the queue.
        if int(caller.get("id", 0)) != self.owner or int(chat.get("id", 0)) != self.chat:
            return True
        records = self.queue.pending_for_owner()
        args = text.split(maxsplit=1)
        if len(args) != 1:
            self.send_text("请点击对应操作的按钮；不支持全部、会话或永久批准。")
        elif len(records) == 1:
            record = records[0]
            if int(message.get("message_id", 0)) <= record["message_id"]:
                self.send_text("这条命令早于审批请求，请使用对应操作的按钮。")
            else:
                response = self.queue.resolve(record["id"], self.owner, self.chat, record["message_id"], "approve")
                print(f"approval command outcome={response}", flush=True)
                self.send_text(html.escape(self.result_text(response)))
        elif records:
            list_anchor = self.send_text("有多条待审批操作，请选择对应请求：",
                           [[{"text": f"{i+1}. {str(r['snapshot'].get('tool_name', ''))[:24]} · {r['id'][:6]}",
                              "callback_data": f"ha:s:{r['id']}"}] for i, r in enumerate(records)])
            self.choice_messages[list_anchor] = {r["id"] for r in records}
        else:
            self.send_text("没有待审批操作，或请求已经过期。")
        return True

    def poll(self):
        offset = self.poll_offset
        while not self.stopping.is_set():
            try:
                with self.update_condition:
                    if len(self.updates) >= 512:
                        self.update_condition.wait(1)
                        continue
                # First verify polling without waiting on an empty long poll.
                # This keeps startup readiness independent of Telegram latency.
                updates = self.tg("getUpdates", {"offset": offset,
                                                 "timeout": 25 if self.polling_ready else 0, "limit": 50,
                                                 "allowed_updates": ["message", "edited_message", "channel_post",
                                                     "edited_channel_post", "callback_query", "my_chat_member",
                                                     "chat_member", "chat_join_request", "message_reaction",
                                                     "message_reaction_count", "inline_query", "chosen_inline_result",
                                                     "shipping_query", "pre_checkout_query", "poll", "poll_answer",
                                                     "business_connection", "business_message", "edited_business_message",
                                                     "deleted_business_messages", "purchased_paid_media"]})
                self.polling_ready = True
                self.last_poll_error = None
                current_ids = {r["id"] for r in self.queue.pending_for_owner()}
                self.choice_messages = {anchor: ids & current_ids for anchor, ids in self.choice_messages.items()
                                        if ids & current_ids}
                for update in updates:
                    try:
                        consumed = self.handle_update(update)
                    except Exception as error:
                        print(f"telegram update handling error={type(error).__name__}", flush=True)
                        # Never forward an approval command to Hermes on failure.
                        query = update.get("callback_query") or {}
                        message = update.get("message") or update.get("edited_message") or {}
                        consumed = str(query.get("data", "")).startswith("ha:") or bool(
                            re.match(r"^/approve(?:@\w+)?(?:\s|$)", message.get("text", ""), re.I))
                    with self.update_condition:
                        # Persist before the next upstream getUpdates acknowledges
                        # it. The downstream gateway independently acknowledges
                        # ordinary updates; restart must not lose that backlog.
                        next_offset = int(update["update_id"]) + 1
                        if self.spool:
                            with self.spool:
                                if not consumed:
                                    self.spool.execute("INSERT OR IGNORE INTO updates VALUES (?,?)",
                                                       (update["update_id"], json.dumps(update)))
                                self.spool.execute("INSERT OR REPLACE INTO cursor VALUES (1,?)", (next_offset,))
                        if not consumed and not any(item["update_id"] == update["update_id"] for item in self.updates):
                            self.updates.append(copy.deepcopy(update))
                        self.poll_offset = next_offset
                        offset = next_offset
                        self.update_condition.notify_all()
            except Exception as error:
                self.polling_ready = False
                self.last_poll_error = (f"HTTP {error.code}" if isinstance(error, urllib.error.HTTPError)
                                        else type(error).__name__)
                self.stopping.wait(2)

    def gateway_updates(self, offset, timeout):
        with self.update_condition:
            if self.spool:
                with self.spool:
                    self.spool.execute("DELETE FROM updates WHERE id < ?", (offset,))
            while self.updates and self.updates[0]["update_id"] < offset:
                self.updates.popleft()
            self.update_condition.notify_all()
            if not self.updates:
                self.update_condition.wait(min(timeout, 25))
            return list(self.updates)[:100]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass  # URLs contain proxy credentials; do not emit them.

    def reply(self, status, value):
        body = json.dumps(value, ensure_ascii=False).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def do_GET(self):
        # PTB percent-encodes the colon in Bot API credentials for file downloads.
        # Match only the exact raw or encoded credential, keeping the file path
        # untouched so the existing traversal checks and upstream URL still apply.
        token = self.server.bridge.config["gateway_proxy_token"]
        file_prefixes = ("/file/bot" + token + "/",
                         "/file/bot" + urllib.parse.quote(token, safe="") + "/")
        file_prefix = next((prefix for prefix in file_prefixes
                            if self.path.startswith(prefix)), None)
        if self.path == "/healthz":
            self.reply(200, {"status": "ok", "telegram_polling": self.server.bridge.polling_ready,
                             "poll_error": self.server.bridge.last_poll_error})
        elif file_prefix is not None:
            bridge = self.server.bridge
            relative = self.path[len(file_prefix):]
            if any(part == ".." for part in urllib.parse.unquote(relative).split("/")) or "?" in relative:
                self.reply(400, {"ok": False})
                return
            try:
                url = "https://api.telegram.org/file/bot" + bridge.config["telegram_token"] + "/" + relative
                with urllib.request.urlopen(url, timeout=35) as response:
                    self.send_response(200)
                    self.send_header("Content-Type", response.headers.get("Content-Type", "application/octet-stream"))
                    length = response.headers.get("Content-Length")
                    if length:
                        self.send_header("Content-Length", length)
                    else:
                        self.send_header("Connection", "close")
                        self.close_connection = True
                    self.end_headers()
                    shutil.copyfileobj(response, self.wfile)
            except Exception:
                self.close_connection = True
        else:
            self.do_POST()

    def do_POST(self):
        bridge = self.server.bridge
        try:
            prefix = "/bot" + bridge.config["gateway_proxy_token"] + "/"
            method = self.path[len(prefix):].split("?", 1)[0] if self.path.startswith(prefix) else ""
            content_type = self.headers.get("Content-Type", "")
            media_upload = (method in MEDIA_UPLOAD_METHODS and
                            content_type.split(";", 1)[0].strip().lower() == "multipart/form-data")
            max_bytes = MAX_MEDIA_REQUEST_BYTES if media_upload else MAX_CONTROL_REQUEST_BYTES
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > max_bytes:
                self.close_connection = True  # Do not interpret an unread body as another request.
                self.reply(413, {"ok": False})
                return
            body = self.rfile.read(length)
            if self.path in ("/hook", "/hermes/pre-tool"):
                token = self.headers.get("Authorization", "").removeprefix("Bearer ")
                if not hmac.compare_digest(token, bridge.config["bridge_hook_token"]):
                    self.reply(401, {"action": "block", "message": "unauthorized hook"})
                    return
                payload = json.loads(body)
                if not isinstance(payload, dict) or payload.get("hook_event_name") != "pre_tool_call":
                    self.reply(400, {"action": "block", "message": "invalid Hermes hook payload"})
                    return
                result = bridge.queue.submit(payload)
                known = {"Approval request expired": "expired", "Approval notice could not be delivered": "notice_failed",
                         "Approval request rejected by owner": "rejected"}
                outcome = "allow" if result.get("action") == "allow" else known.get(result.get("message"), "blocked")
                print(f"approval hook outcome={outcome}", flush=True)
                self.reply(200, result)
                return
            if not self.path.startswith(prefix):
                self.reply(404, {"ok": False})
                return
            if not re.fullmatch(r"[A-Za-z]+", method):
                self.reply(400, {"ok": False})
                return
            fields = decode_fields(body, self.headers.get("Content-Type", ""))
            if method == "getUpdates":
                result = bridge.gateway_updates(int(fields.get("offset", 0)), int(fields.get("timeout", 0)))
                self.reply(200, {"ok": True, "result": result})
            elif method == "deleteWebhook":
                # Gateway's PTB startup uses this; it must not mutate the trusted
                # poller or drop the real Telegram queue.
                self.reply(200, {"ok": True, "result": True})
            elif method in {"getMe", "getFile", "sendMessage", "sendPhoto", "sendDocument", "sendAudio",
                            "sendMessageDraft", "sendRichMessage", "sendRichMessageDraft", "createForumTopic", "editForumTopic",
                            "sendVoice", "sendVideo", "sendAnimation", "sendMediaGroup", "sendSticker",
                            "sendChatAction", "editMessageText", "editMessageCaption", "editMessageReplyMarkup",
                            "deleteMessage", "setMessageReaction", "answerCallbackQuery", "getChat",
                            "getChatMember", "getChatAdministrators", "setMyCommands", "getMyCommands",
                            "setMyDescription", "setMyShortDescription", "getWebhookInfo"}:
                with bridge.protected_lock:
                    try:
                        protected = (int(fields.get("chat_id", 0)), int(fields.get("message_id", 0))) in bridge.protected_messages
                    except (ValueError, TypeError):
                        protected = False  # Bot API also accepts @username destinations.
                if protected or str(fields.get("callback_data", "")).startswith("ha:"):
                    self.reply(403, {"ok": False, "description": "approval message is protected"})
                    return
                headers = {"Content-Type": self.headers.get("Content-Type", "application/json")}
                request = urllib.request.Request(bridge.bot_url + method, body if body else None, headers,
                                                 method="POST" if body else "GET")
                try:
                    with urllib.request.urlopen(request, timeout=35) as response:
                        self.reply(200, json.load(response))
                except urllib.error.HTTPError as error:
                    # Preserve Bot API errors such as RetryAfter/BadRequest for
                    # PTB without logging the credential-bearing request URL.
                    value = json.load(error)
                    self.reply(error.code, value)
            else:
                self.reply(403, {"ok": False, "description": "method unavailable on Hermes proxy"})
        except Exception:
            self.reply(503, {"action": "block", "message": "Hermes approval bridge unavailable", "ok": False})


def main():
    with open(os.environ["HERMES_APPROVAL_BRIDGE_CONFIG"]) as stream:
        config = json.load(stream)
    bridge = Bridge(config)
    server = ThreadingHTTPServer(("127.0.0.1", int(config.get("port", 37243))), Handler)
    server.daemon_threads = True
    server.bridge = bridge
    threading.Thread(target=bridge.poll, daemon=True).start()
    try:
        server.serve_forever()
    finally:
        bridge.stopping.set()
        server.server_close()


if __name__ == "__main__":
    main()
