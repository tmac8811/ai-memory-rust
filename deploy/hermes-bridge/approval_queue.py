"""Thread-safe, single-use Telegram approval gate for Hermes hook calls.

The queue owns the exact hook payload while a request waits. Approval codes are
never sent to Hermes or Telegram. Policy is re-evaluated under a per-session
lock at the moment an owner selects a request.
"""

from __future__ import annotations

import copy
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Callable


_APPROVAL_MESSAGE = re.compile(
    r"^敏感配置操作需要一次性确认(?:（无需等待 Jev 审查，可单次确认放行）)?。"
    r"请回复：确认操作 ([0-9a-f]{12})。"
    r"授权仅适用于当前会话和完全相同的操作，5 分钟内使用一次。$"
)
_CODE = re.compile(r"确认操作 [0-9a-f]{12}")
_RAW_CODE = re.compile(r"[0-9a-f]{12}")
_APPROVAL_METADATA = "agentHookdApproval"
_APPROVAL_REASON = "敏感配置操作需要一次性确认。"


def _block(message: str) -> dict:
    return {"action": "block", "message": message, "reason": message}


def _sanitize(value, approval_codes=()):
    if isinstance(value, dict):
        metadata = value.get("metadata")
        approval = metadata.get(_APPROVAL_METADATA) if isinstance(metadata, dict) else None
        code = approval.get("code") if isinstance(approval, dict) else None
        if isinstance(code, str) and _RAW_CODE.fullmatch(code):
            approval_codes = (*approval_codes, code)
    if isinstance(value, str):
        value = _CODE.sub("确认操作 [已隐藏]", value)
        for code in approval_codes:
            value = value.replace(code, "[已隐藏]")
        return value
    if isinstance(value, dict):
        return {
            key: _sanitize(item, approval_codes)
            for key, item in value.items()
            if key != _APPROVAL_METADATA
        }
    if isinstance(value, list):
        return [_sanitize(item, approval_codes) for item in value]
    return value


def _approval_code(response: dict) -> str | None:
    if response.get("action") != "block":
        return None
    metadata = response.get("metadata")
    if isinstance(metadata, dict) and _APPROVAL_METADATA in metadata:
        approval = metadata[_APPROVAL_METADATA]
        if not isinstance(approval, dict) or approval.get("status") != "pending":
            return None
        code = approval.get("code")
        return code if isinstance(code, str) and _RAW_CODE.fullmatch(code) else None
    # Compatibility with older policy backends only. A present but invalid
    # structured approval must never downgrade to parsing human-facing prose.
    message = response.get("message")
    if not isinstance(message, str):
        return None
    match = _APPROVAL_MESSAGE.fullmatch(message)
    return match.group(1) if match else None


@dataclass
class _Pending:
    id: str
    snapshot: dict
    deadline: float
    session: str
    reason: str
    event: threading.Event = field(default_factory=threading.Event)
    chat_id: int | None = None
    message_id: int | None = None
    state: str = "pending"
    result: dict | None = None

    def public(self) -> dict:
        return {
            "id": self.id,
            "snapshot": copy.deepcopy(self.snapshot),
            "deadline": self.deadline,
            "session": self.session,
            "reason": self.reason,
            "chat_id": self.chat_id,
            "message_id": self.message_id,
        }


class ApprovalQueue:
    def __init__(
        self,
        owner_id: int,
        evaluate: Callable[[dict], dict],
        approve: Callable[[str, str], bool],
        send_notice: Callable[[dict], tuple[int, int]],
        ttl_seconds: float = 180,
        clock: Callable[[], float] = time.monotonic,
        max_pending: int = 128,
    ):
        if ttl_seconds <= 0 or max_pending <= 0:
            raise ValueError("ttl_seconds and max_pending must be positive")
        self.owner_id = owner_id
        self.evaluate = evaluate
        self.approve = approve
        self.send_notice = send_notice
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self.max_pending = max_pending
        self._lock = threading.Lock()
        self._session_locks: dict[str, threading.Lock] = {}
        self._pending: dict[str, _Pending] = {}

    def _session_lock(self, session: str) -> threading.Lock:
        with self._lock:
            return self._session_locks.setdefault(session, threading.Lock())

    def _evaluate(self, snapshot: dict) -> dict:
        try:
            response = self.evaluate(copy.deepcopy(snapshot))
        except Exception:
            return _block("Policy backend evaluation failed")
        if not isinstance(response, dict) or response.get("action") not in ("allow", "block"):
            return _block("Policy backend returned an invalid response")
        if response["action"] == "block" and (
            not isinstance(response.get("message"), str) or not response["message"].strip()
        ):
            return _block("Policy backend returned a block without a reason")
        return response

    def _expire_locked(self) -> None:
        now = self.clock()
        for record in self._pending.values():
            if record.state in ("pending", "resolving") and now >= record.deadline:
                record.state = "done"
                record.result = _block("Approval request expired")
                record.event.set()

    def submit(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            return _block("Invalid Hermes hook payload")
        snapshot = copy.deepcopy(payload)
        session = snapshot.get("session_id")
        has_session = isinstance(session, str) and bool(session.strip())
        with self._session_lock(session) if has_session else threading.Lock():
            initial = self._evaluate(snapshot)
        if _approval_code(initial) is None:
            return _sanitize(copy.deepcopy(initial))
        if not has_session:
            return _block("Hermes approval request has no session_id")

        with self._lock:
            self._expire_locked()
            active_count = sum(item.state in ("pending", "resolving") for item in self._pending.values())
            if active_count >= self.max_pending:
                return _block("Approval queue is full")
            request_id = secrets.token_hex(16)
            # Backend prose is not a public transport: it may include the code
            # in any language or format. Keep the owner notice code-free.
            reason = _APPROVAL_REASON
            record = _Pending(request_id, snapshot, self.clock() + self.ttl_seconds, session, reason)
            self._pending[request_id] = record

        try:
            anchor = self.send_notice(record.public())
            if (
                not isinstance(anchor, tuple)
                or len(anchor) != 2
                or not all(isinstance(value, int) for value in anchor)
            ):
                raise ValueError("notice callback must return (chat_id, message_id)")
            with self._lock:
                if record.state == "pending":
                    record.chat_id, record.message_id = anchor
        except Exception:
            with self._lock:
                record.state = "done"
                record.result = _block("Approval notice could not be delivered")
                record.event.set()

        while not record.event.is_set():
            remaining = record.deadline - self.clock()
            if remaining <= 0:
                with self._lock:
                    self._expire_locked()
                break
            record.event.wait(remaining)
        with self._lock:
            self._pending.pop(record.id, None)
            return copy.deepcopy(record.result or _block("Approval request was not completed"))

    def resolve(
        self,
        request_id: str,
        user_id: int,
        chat_id: int,
        message_id: int,
        choice: str,
    ) -> str:
        with self._lock:
            self._expire_locked()
            record = self._pending.get(request_id)
            if record is None or record.state != "pending":
                return "invalid"
            if (
                user_id != self.owner_id
                or record.chat_id != chat_id
                or record.message_id != message_id
                or choice not in ("approve", "reject")
            ):
                return "invalid"
            record.state = "resolving"

        if choice == "reject":
            outcome = "rejected"
            result = _block("Approval request rejected by owner")
        else:
            outcome, result = self._resolve_approve(record)

        with self._lock:
            self._expire_locked()
            if record.state == "done":
                return "expired"
            record.result = result
            record.state = "done"
            record.event.set()
        return outcome

    def _resolve_approve(self, record: _Pending) -> tuple[str, dict]:
        with self._session_lock(record.session):
            if self.clock() >= record.deadline:
                return "expired", _block("Approval request expired")
            # Recheck the exact snapshot against current policy and expiry.
            # This also supports older backends with a single session slot;
            # only this fresh evaluation may supply the code sent to /approve.
            fresh = self._evaluate(record.snapshot)
            code = _approval_code(fresh)
            if code is None:
                return "blocked", _block("Approval request no longer matches backend policy")
            if self.clock() >= record.deadline:
                return "expired", _block("Approval request expired")
            try:
                approved = self.approve(record.session, code)
            except Exception:
                self._evaluate(record.snapshot)
                return "blocked", _block("Policy backend approval failed")
            if approved is not True:
                self._evaluate(record.snapshot)
                return "blocked", _block("Policy backend rejected approval")
            final = self._evaluate(record.snapshot)
            if self.clock() >= record.deadline:
                return "expired", _block("Approval request expired")
            if final.get("action") != "allow":
                self._evaluate(record.snapshot)
                return "blocked", _block("Policy backend did not allow the approved operation")
            return "approved", _sanitize(copy.deepcopy(final))

    def pending_for_owner(self) -> list[dict]:
        with self._lock:
            self._expire_locked()
            return [
                record.public()
                for record in self._pending.values()
                if record.state == "pending"
                and record.chat_id is not None
                and record.message_id is not None
            ]
