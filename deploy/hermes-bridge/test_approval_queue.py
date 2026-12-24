import copy
import importlib.util
import json
import pathlib
import threading
import unittest


SPEC = importlib.util.spec_from_file_location(
    "approval_queue", pathlib.Path(__file__).with_name("approval_queue.py")
)
MODULE = importlib.util.module_from_spec(SPEC)
import sys
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)
ApprovalQueue = MODULE.ApprovalQueue


def approval_message(code):
    return (
        f"敏感配置操作需要一次性确认。请回复：确认操作 {code}。"
        "授权仅适用于当前会话和完全相同的操作，5 分钟内使用一次。"
    )


class FakeBackend:
    def __init__(self):
        self.lock = threading.Lock()
        self.sequence = 0
        self.slots = {}
        self.grants = {}
        self.approve_calls = []
        self.evaluated = []
        self.fail_approve = False
        self.grant_then_raise = False

    def evaluate(self, payload):
        with self.lock:
            snapshot = copy.deepcopy(payload)
            self.evaluated.append(snapshot)
            session = payload["session_id"]
            identity = json.dumps(payload, sort_keys=True)
            if self.grants.pop((session, identity), False):
                return {"action": "allow", "message": "approved"}
            self.sequence += 1
            code = f"{self.sequence:012x}"
            self.slots[session] = (code, identity)
            return {"action": "block", "message": approval_message(code)}

    def approve(self, session, code):
        with self.lock:
            self.approve_calls.append((session, code))
            if self.fail_approve:
                raise RuntimeError("backend down")
            slot = self.slots.get(session)
            if slot is None or slot[0] != code:
                return False
            self.grants[(session, slot[1])] = True
            if self.grant_then_raise:
                raise RuntimeError("response lost after grant")
            return True


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.backend = FakeBackend()
        self.notices = []
        self.notice_lock = threading.Lock()
        self.queue = ApprovalQueue(
            42, self.backend.evaluate, self.backend.approve, self.notice
        )

    def notice(self, record):
        with self.notice_lock:
            self.notices.append(copy.deepcopy(record))
            return 900, len(self.notices)

    def start(self, payload):
        result = {}
        expected_count = len(self.notices) + 1
        thread = threading.Thread(
            target=lambda: result.setdefault("value", self.queue.submit(payload)), daemon=True
        )
        thread.start()
        self.wait_pending(expected_count)
        return thread, result

    def wait_pending(self, count):
        # Event synchronizes the test with the send_notice callback; the small
        # bounded wait only protects against a hung implementation.
        deadline = threading.Event()
        for _ in range(100):
            if len(self.queue.pending_for_owner()) >= count:
                return
            deadline.wait(0.01)
        self.fail("request did not become pending")

    def resolve(self, record, choice="approve", **overrides):
        args = dict(
            request_id=record["id"], user_id=42, chat_id=record["chat_id"],
            message_id=record["message_id"], choice=choice,
        )
        args.update(overrides)
        return self.queue.resolve(**args)

    def test_allow_and_hard_block_do_not_send_notice(self):
        self.assertEqual(
            ApprovalQueue(42, lambda _: {"action": "allow"}, self.backend.approve, self.notice)
            .submit({"session_id": "s"})["action"], "allow"
        )
        hard = {"action": "block", "message": "Dangerous operation"}
        self.assertEqual(
            ApprovalQueue(42, lambda _: hard, self.backend.approve, self.notice)
            .submit({"session_id": "s"}), hard
        )
        self.assertEqual(self.notices, [])
        self.assertEqual(
            ApprovalQueue(42, lambda _: {"action": "allow"}, self.backend.approve, self.notice)
            .submit({"tool_name": "terminal"})["action"], "allow"
        )

    def test_click_allows_once_and_codes_never_leave_queue(self):
        payload = {"session_id": "s", "tool_name": "terminal", "tool_input": {"command": "cat ~/.ssh/config"}, "cwd": "/work"}
        thread, result = self.start(payload)
        record = self.queue.pending_for_owner()[0]
        self.assertEqual(record["snapshot"], payload)
        self.assertRegex(record["id"], r"^[0-9a-f]{32}$")
        self.assertEqual(record["reason"], "敏感配置操作需要一次性确认。")
        self.assertNotIn("确认操作", json.dumps(record, ensure_ascii=False))
        self.assertEqual(self.resolve(record), "approved")
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result["value"]["action"], "allow")
        self.assertEqual(self.queue.pending_for_owner(), [])
        self.assertEqual(self.resolve(record), "invalid")
        self.assertEqual(len(self.backend.approve_calls), 1)

    def test_structured_approval_survives_changed_prose_and_hides_code(self):
        legacy_evaluate = self.backend.evaluate
        codes = []
        def structured_evaluate(payload):
            response = legacy_evaluate(payload)
            if response["action"] == "block":
                code = MODULE._approval_code(response)
                codes.append(code)
                response["message"] = f"Please approve this request: {code}"
                response["metadata"] = {"agentHookdApproval": {
                    "status": "pending", "code": code, "expiresAtMs": 2000000000000,
                }}
            return response
        self.queue.evaluate = structured_evaluate
        thread, result = self.start({"session_id": "structured", "tool_name": "terminal"})
        record = self.queue.pending_for_owner()[0]
        for code in codes:
            self.assertNotIn(code, json.dumps(record, ensure_ascii=False))
            self.assertNotIn(code, json.dumps(self.notices, ensure_ascii=False))
        self.assertEqual(self.resolve(record), "approved")
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result["value"]["action"], "allow")

    def test_malformed_structured_approval_does_not_fall_back_or_leak_code(self):
        code = "abcdef123456"
        for approval in [None, {}, {"status": "granted", "code": code},
                         {"status": "pending", "code": "invalid"}]:
            with self.subTest(approval=approval):
                response = {
                    "action": "block", "message": approval_message(code),
                    "metadata": {"agentHookdApproval": approval},
                }
                self.assertIsNone(MODULE._approval_code(response))
        response = {
            "action": "allow", "message": f"Internal value {code}",
            "metadata": {"agentHookdApproval": {"status": "pending", "code": code}},
        }
        queue = ApprovalQueue(42, lambda _: response, self.backend.approve, self.notice)
        public = queue.submit({"session_id": "structured"})
        self.assertNotIn(code, json.dumps(public))
        self.assertNotIn("agentHookdApproval", public.get("metadata", {}))

    def test_reject_never_calls_approve(self):
        thread, result = self.start({"session_id": "s", "tool_name": "terminal"})
        record = self.queue.pending_for_owner()[0]
        self.assertEqual(self.resolve(record, "reject"), "rejected")
        thread.join(2)
        self.assertEqual(result["value"]["action"], "block")
        self.assertEqual(self.backend.approve_calls, [])

    def test_snapshot_is_bound_despite_caller_and_listing_mutation(self):
        original = {"session_id": "s", "tool_name": "terminal", "tool_input": {"command": "cat /safe"}, "cwd": "/work"}
        expected = copy.deepcopy(original)
        thread, result = self.start(original)
        original["tool_input"]["command"] = "rm -rf /"
        record = self.queue.pending_for_owner()[0]
        record["snapshot"]["cwd"] = "/other"
        self.assertEqual(self.resolve(record), "approved")
        thread.join(2)
        self.assertEqual(result["value"]["action"], "allow")
        self.assertTrue(all(item == expected for item in self.backend.evaluated))

    def test_same_session_pending_selected_out_of_order(self):
        first, first_result = self.start({"session_id": "s", "tool_input": {"command": "cat /one"}})
        first_record = self.queue.pending_for_owner()[0]
        second, second_result = self.start({"session_id": "s", "tool_input": {"command": "cat /two"}})
        records = self.queue.pending_for_owner()
        second_record = next(item for item in records if item["id"] != first_record["id"])
        self.assertEqual(len(records), 2)
        self.assertEqual(self.resolve(second_record), "approved")
        self.assertEqual(self.resolve(first_record), "approved")
        first.join(2); second.join(2)
        self.assertEqual(first_result["value"]["action"], "allow")
        self.assertEqual(second_result["value"]["action"], "allow")
        self.assertEqual(len(self.backend.approve_calls), 2)

    def test_same_session_concurrent_resolves_are_serialized(self):
        first, first_result = self.start({"session_id": "s", "tool_input": {"command": "cat /one"}})
        second, second_result = self.start({"session_id": "s", "tool_input": {"command": "cat /two"}})
        records = self.queue.pending_for_owner()
        outcomes = []
        outcome_lock = threading.Lock()
        def click(record):
            value = self.resolve(record)
            with outcome_lock:
                outcomes.append(value)
        clicks = [threading.Thread(target=click, args=(record,)) for record in records]
        for clicker in clicks:
            clicker.start()
        for clicker in clicks:
            clicker.join(2)
        first.join(2); second.join(2)
        self.assertEqual(sorted(outcomes), ["approved", "approved"])
        self.assertEqual(first_result["value"]["action"], "allow")
        self.assertEqual(second_result["value"]["action"], "allow")

    def test_authorization_requires_owner_chat_and_anchor(self):
        thread, result = self.start({"session_id": "s"})
        record = self.queue.pending_for_owner()[0]
        self.assertEqual(self.resolve(record, user_id=43), "invalid")
        self.assertEqual(self.resolve(record, chat_id=901), "invalid")
        self.assertEqual(self.resolve(record, message_id=999), "invalid")
        self.assertEqual(self.resolve(record, choice="other"), "invalid")
        self.assertEqual(self.backend.approve_calls, [])
        self.assertEqual(self.resolve(record, "reject"), "rejected")
        thread.join(2)
        self.assertEqual(result["value"]["action"], "block")

    def test_ttl_uses_fake_clock_without_sleep(self):
        now = [100.0]
        queue = ApprovalQueue(42, self.backend.evaluate, self.backend.approve, self.notice,
                              ttl_seconds=5, clock=lambda: now[0])
        result = {}
        thread = threading.Thread(target=lambda: result.setdefault("value", queue.submit({"session_id": "s"})), daemon=True)
        thread.start()
        ready = threading.Event()
        for _ in range(100):
            records = queue.pending_for_owner()
            if records:
                break
            ready.wait(0.01)
        else:
            self.fail("request did not become pending")
        record = records[0]
        now[0] = 106.0
        self.assertEqual(queue.pending_for_owner(), [])
        self.assertEqual(queue.resolve(record["id"], 42, 900, 1, "approve"), "invalid")
        thread.join(2)
        self.assertEqual(result["value"]["action"], "block")
        self.assertEqual(self.backend.approve_calls, [])

    def test_malformed_backend_and_approve_error_block(self):
        bad = ApprovalQueue(42, lambda _: {"action": "maybe"}, self.backend.approve, self.notice)
        self.assertEqual(bad.submit({"session_id": "s"})["action"], "block")
        self.assertEqual(self.notices, [])
        missing_reason = ApprovalQueue(42, lambda _: {"action": "block"}, self.backend.approve, self.notice)
        self.assertIn("without a reason", missing_reason.submit({"session_id": "s"})["message"])
        thread, result = self.start({"session_id": "s"})
        self.backend.fail_approve = True
        record = self.queue.pending_for_owner()[0]
        self.assertEqual(self.resolve(record), "blocked")
        thread.join(2)
        self.assertEqual(result["value"]["action"], "block")

    def test_ambiguous_approve_failure_discards_possible_grant(self):
        thread, result = self.start({"session_id": "s", "tool_input": {"command": "cat /one"}})
        self.backend.grant_then_raise = True
        record = self.queue.pending_for_owner()[0]
        self.assertEqual(self.resolve(record), "blocked")
        thread.join(2)
        self.assertEqual(result["value"]["action"], "block")
        self.assertEqual(self.backend.grants, {})
        # The same operation cannot inherit a grant from the failed click.
        self.backend.grant_then_raise = False
        pending = {}
        next_thread = threading.Thread(target=lambda: pending.setdefault("value", self.queue.submit(record["snapshot"])), daemon=True)
        next_thread.start()
        ready = threading.Event()
        for _ in range(100):
            records = self.queue.pending_for_owner()
            if records:
                break
            ready.wait(0.01)
        else:
            self.fail("new request was unexpectedly allowed")
        self.assertEqual(self.resolve(records[0], "reject"), "rejected")
        next_thread.join(2)

    def test_expiration_during_approval_never_releases(self):
        now = [10.0]
        backend = FakeBackend()
        def approve_and_advance(session, code):
            accepted = backend.approve(session, code)
            now[0] = 16.0
            return accepted
        queue = ApprovalQueue(42, backend.evaluate, approve_and_advance, self.notice,
                              ttl_seconds=5, clock=lambda: now[0])
        result = {}
        thread = threading.Thread(target=lambda: result.setdefault("value", queue.submit({"session_id": "s"})), daemon=True)
        thread.start()
        ready = threading.Event()
        for _ in range(100):
            records = queue.pending_for_owner()
            if records:
                break
            ready.wait(0.01)
        else:
            self.fail("request did not become pending")
        record = records[0]
        self.assertEqual(queue.resolve(record["id"], 42, record["chat_id"], record["message_id"], "approve"), "expired")
        thread.join(2)
        self.assertEqual(result["value"]["action"], "block")

    def test_capacity_and_notice_failure_block(self):
        queue = ApprovalQueue(42, self.backend.evaluate, self.backend.approve,
                              lambda _: (_ for _ in ()).throw(RuntimeError("send failed")))
        self.assertEqual(queue.submit({"session_id": "s"})["action"], "block")
        self.assertEqual(queue.pending_for_owner(), [])
        thread, result = self.start({"session_id": "a"})
        limited = ApprovalQueue(42, self.backend.evaluate, self.backend.approve, self.notice, max_pending=1)
        # Capacity is per queue instance; create one pending request in this queue.
        pending = {}
        waiter = threading.Thread(target=lambda: pending.setdefault("value", limited.submit({"session_id": "x"})), daemon=True)
        waiter.start()
        ready = threading.Event()
        for _ in range(100):
            records = limited.pending_for_owner()
            if records:
                break
            ready.wait(0.01)
        else:
            self.fail("limited queue did not become pending")
        self.assertIn("full", limited.submit({"session_id": "y"})["message"])
        record = records[0]
        self.assertEqual(limited.resolve(record["id"], 42, record["chat_id"], record["message_id"], "reject"), "rejected")
        waiter.join(2)
        self.assertEqual(pending["value"]["action"], "block")
        self.assertEqual(self.resolve(self.queue.pending_for_owner()[0], "reject"), "rejected")
        thread.join(2)
        self.assertEqual(result["value"]["action"], "block")


if __name__ == "__main__":
    unittest.main()
