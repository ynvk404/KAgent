# Giữ Evidence từ bên tạo trong giới hạn; mã băm mô tả đúng phần thân đã lưu.
# HTTP do bộ điều khiển tiếp nhận có thể giữ dữ liệu thô theo chính sách lab.
# Các nguồn khác và bản ghi lịch sử vẫn theo hợp đồng riêng.
from __future__ import annotations

from dataclasses import dataclass, asdict, replace
import hashlib
import json
import time
from typing import Any, Callable, Literal
from urllib.parse import urlsplit
import uuid
from pathlib import Path
import os
import errno
import stat

_OWNER_UNSET = object()


class ObservationPersistenceError(OSError):
    # Lỗi lưu trữ dự kiến; không chứa kết quả, đường dẫn hoặc thông tin xác thực.

    def __init__(self, persistence: Literal["failed", "unknown"]):
        super().__init__("observation persistence " + persistence)
        self.persistence = persistence


def _owned_stream(fd: int, mode: str):
    try:
        return os.fdopen(fd, mode)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise



# Biểu diễn dữ liệu quan sát thu được trong quá trình kiểm thử
@dataclass(frozen=True)
class Observation:
    id: str
    epoch: str
    method: str
    url: str
    transport: str
    request_hash: str
    response_hash: str
    status: int
    body: bytes
    complete: bool
    observed_at: float
    # Metadata gắn Observation generic với Candidate.
    # Observation cũ hoặc chuyên gia không có ràng buộc này nên lượt generic không được mượn.
    candidate_id: str | None = None
    probe_binding: str | None = None
    source_kind: str | None = None
    producer: str | None = None
    session_id: str | None = None
    objective_id: str | None = None
    attempt_id: str | None = None
    candidate_binding: str | None = None
    retained_hash: str | None = None
    response_headers: tuple[tuple[str, str], ...] = ()
    elapsed_ms: float | None = None
    execution_status: str | None = None
    truncated: bool | None = None
    response_cap: int | None = None
    invocation_id: str | None = None
    source_details: dict[str, Any] | None = None


@dataclass(frozen=True)
class VerifiedResult:
    outcome: str
    observed_impact: str
    severity: str
    observation_ids: tuple[str, ...]
    response_excerpt: str = ""
    verification_source: str = "trusted-adapter"


# Quản lý các bản ghi quan sát và thông tin nguồn phục vụ đối chiếu bằng chứng
class ObservationStore:
    def __init__(self):
        self._items: dict[str, Observation] = {}
        self._verifiers: dict[str, Callable[[Any, tuple[Observation, ...]], VerifiedResult | None]] = {}
        self._results: dict[str, tuple[str, tuple[str, ...], VerifiedResult, str]] = {}
        self.storage: Path | None = None
        self._historical: set[str] = set()
        self._reviews: dict[str, str] = {}
        self.owner_provider: Callable[[], dict | None] = lambda: None

    def attach_storage(self, path: Path) -> None:
        self.storage = path
        if path.exists():
            raw = json.loads(path.read_text())
            for row in raw.get("observations", [])[-256:]:
                row["body"] = bytes.fromhex(row["body"])
                row["response_headers"] = tuple(tuple(x) for x in row.get("response_headers", []))
                item = Observation(**row)
                self._items[item.id] = item
            for key, row in raw.get("results", {}).items():
                result = VerifiedResult(**{**row[2], "observation_ids": tuple(row[2]["observation_ids"])})
                self._results[key] = (row[0], tuple(row[1]), result, row[3])
                self._historical.add(key)

    def persist(self) -> None:
        self._persist_snapshot(self._items)

    def _persist_snapshot(self, items: dict[str, Observation]) -> None:
        # Ghi bản chụp dự kiến mà chưa công bố bản ghi hoặc loại dữ liệu đang có.
        # Giao dịch đồng bộ tránh việc ghi nền tiếp tục thay file sau khi bên gọi đã khôi phục trạng thái.
        if self.storage is None:
            return
        from src.redaction.redact import apply_evidence
        rows = []
        for item in items.values():
            row = asdict(item)
            # Với bản ghi chưa có retained_hash, chỉ lưu bằng chứng tối thiểu đã che, không giữ thông tin xác thực.
            # Mã băm phản hồi gốc tách riêng với bản dẫn xuất đã che.
            if item.retained_hash is None:
                row["url"] = apply_evidence(row["url"])
                row["body"] = apply_evidence(item.body.decode(errors="replace")).encode().hex()
            else:
                # Giữ nguyên lớp bao đã che và tính mã băm lúc capture; che lại có thể đổi định danh khi khôi phục.
                row["body"] = item.body.hex()
            rows.append(row)
        results = {key: [epoch, refs, asdict(result), identity]
                   for key, (epoch, refs, result, identity) in self._results.items()}
        for row in results.values():
            for field in ('observed_impact', 'response_excerpt'):
                row[2][field] = apply_evidence(row[2][field])
        # Lỗi tuần tự hóa hoặc che dữ liệu là lỗi biểu diễn/lập trình; không che như lỗi hệ thống file dự kiến.
        data = json.dumps({"observations": rows, "results": results})
        temp = self.storage.with_suffix(".tmp")
        # Evidence thô của lab cần quyền file riêng tư ngay từ file tạm.
        # Không đi theo liên kết tượng trưng có sẵn ở đường dẫn file tạm.
        created = False
        replacing = False
        try:
            self.storage.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            created = True
            stream = _owned_stream(fd, "w")
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(stream.fileno(), 0o600)
                else:
                    temp.chmod(0o600)
                # Giữ thế hệ, định danh và mã băm để khôi phục đúng dữ liệu cũ.
                if stream.write(data) != len(data):
                    raise OSError("incomplete observation snapshot write")
                stream.flush()
                os.fsync(stream.fileno())
            except BaseException:
                try:
                    stream.close()
                except OSError:
                    pass
                raise
            else:
                stream.close()
            temp.chmod(0o600)
            replacing = True
            temp.replace(self.storage)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                # O_NOFOLLOW bảo vệ tính toàn vẹn, không phải dấu hiệu kho lưu trữ gián đoạn.
                raise
            if replacing and self._snapshot_committed(data.encode()):
                return
            raise ObservationPersistenceError("unknown" if replacing else "failed") from exc
        finally:
            if created:
                try:
                    temp.unlink(missing_ok=True)
                except OSError:
                    # File tạm còn sót không phải Observation hoặc biên nhận đã được công bố.
                    pass

    def _snapshot_committed(self, expected: bytes) -> bool:
        # Kiểm tra có giới hạn xem đúng bản chụp này đã được thay vào file sau lỗi chưa rõ kết quả hay chưa.
        assert self.storage is not None
        try:
            fd = os.open(self.storage, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with _owned_stream(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                        or (hasattr(os, "getuid") and info.st_uid != os.getuid())
                        or info.st_size != len(expected)):
                    return False
                return stream.read(len(expected) + 1) == expected
        except OSError:
            return False

    @staticmethod
    def candidate_identity(candidate) -> str:
        return hashlib.sha256(json.dumps([getattr(candidate, field, None) for field in
            ("candidate_class", "target", "endpoint", "method", "parameter", "location",
             "baseline_request_ref", "auth_context_ref", "content_type", "request_template")], default=str).encode()).hexdigest()

    def capture(self, action, status: int, body: bytes, *, complete: bool,
                validation_binding: tuple[str, str] | None = None, owner: Any = _OWNER_UNSET,
                response_headers=(), elapsed_ms=None, source_kind="native-http",
                producer="http", execution_status="completed", truncated=None, source_details=None,
                redact_text: Callable[[str], str] | None = None, retain_body: bool = False) -> str:
        from src.redaction.redact import apply_evidence
        from src.workflow.assessment import digest, source_row
        # Chụp chủ sở hữu trước thực thi; không lấy chủ sở hữu từ lời mô tả bằng chứng.
        owner = self.owner_provider() if owner is _OWNER_UNSET else owner
        owner = owner or {}
        redact = redact_text or apply_evidence
        allowed_headers = {"location", "content-type", "content-length", "content-encoding",
                           "content-security-policy", "x-frame-options", "x-content-type-options",
                           "access-control-allow-origin", "access-control-allow-credentials",
                           "access-control-allow-methods", "vary", "cache-control"}
        headers = tuple((str(k).lower(), redact(str(v))[:2000])
                        for k, v in response_headers if str(k).lower() in allowed_headers)[:24]
        retained_body = body if retain_body else redact(body.decode(errors="replace")).encode()
        retained_truncated = len(retained_body) > 65536
        if source_kind == "tool-output":
            source_details = {**(source_details or {}), "retention_input_bytes": len(retained_body)}
        retained = retained_body[:65536]
        if not retain_body:
            # Che toàn bộ lớp bao có giới hạn trước khi giới hạn byte.
            # Tránh để lại chuỗi UTF-8 bị cắt dở trong biểu diễn văn bản được giữ lại.
            retained = retained.decode("utf-8", errors="ignore").encode("utf-8")
        complete = complete and not retained_truncated
        item = Observation("obs_" + uuid.uuid4().hex, action.epoch, action.method,
            redact(action.url), action.transport_address, action.digest,
            hashlib.sha256(body).hexdigest(), status,
            retained, complete, time.time(),
            owner.get("candidate_id") or (validation_binding or (None, None))[0],
            (validation_binding or (None, None))[1], source_kind, producer,
            owner.get("session_id"), owner.get("objective_id"), owner.get("id"),
            owner.get("candidate_binding"), None, headers, elapsed_ms, execution_status,
            (not complete if truncated is None else truncated) or retained_truncated, getattr(action, "response_cap", None),
            getattr(action, "invocation_id", None), source_details)
        item = replace(item, retained_hash=digest(source_row(item)))
        staged = {**self._items, item.id: item}
        while len(staged) > 256:
            del staged[next(iter(staged))]
        self._persist_snapshot(staged)
        self._items = staged
        return item.id

    def capture_output(self, producer, output, *, owner, completed=True, truncated=False) -> str:
        from types import SimpleNamespace
        from src.permission.runtime.execution import _active
        active = _active.get()
        receipt = active[1] if active else None
        owner = owner or {}
        body = str(output).encode()
        truncated = truncated or len(body) > 65536
        action = SimpleNamespace(epoch=owner.get("epoch", ""), method="OUTPUT", url="",
                                 transport_address="process", digest=receipt.digest if receipt else "",
                                 response_cap=65536, invocation_id=receipt.id if receipt else None)
        key = self.capture(action, 0, body, complete=completed and not truncated,
                           owner=owner, source_kind="tool-output", producer=producer,
                           execution_status="completed" if completed else "failed", truncated=truncated,
                           source_details={"hash_basis": "bounded-rendered-envelope-utf8"})
        return key

    def import_capture(self, capture, *, owner, runtime_store=None) -> str:
        # Nhập capture cầu nối đã chọn và đúng phạm vi; liên kết nguồn không phải thực thi gốc.
        from types import SimpleNamespace
        from src.browser.redacted_view import request_view
        from src.workflow.assessment import digest
        from src.browser.scoped_store import ScopedCaptureStore
        from src.permission.runtime.execution import current_policy
        policy = current_policy()
        trusted = bool(policy is not None and policy.observations is self
            and type(runtime_store) is ScopedCaptureStore and runtime_store.policy is policy
            and policy.nested_allowed() and runtime_store.get_request(capture.id) is capture)
        view = request_view(capture)
        body = (view.get("response_body") or "").encode()[:65536]
        action = SimpleNamespace(epoch=(owner or {}).get("epoch", "") or (
            policy.engagement.http_permissions.epoch if trusted and policy is not None else ""), method=capture.method,
            url=capture.url, transport_address="import", digest=digest({"method": capture.method,
                "url": view.get("url"), "request_body": view.get("request_body")}), response_cap=65536)
        details = {"import_id": "import_" + uuid.uuid4().hex, "capture_id": capture.id,
            "bridge_source": capture.source, "received_at": capture.received_at,
            "time_basis": "local-import", "reported_elapsed_ms": capture.elapsed_ms,
            "original_owner": None, "receipt_id": None,
            "original_request_hash": None, "original_response_hash": None,
            "hash_basis": "bounded-capture-string-utf8" if trusted else "selected-redacted-import",
            "completeness": "source-reported" if capture.response_complete is not None else "unknown"}
        if trusted:
            assert policy is not None
            details["body_representation"] = "bounded-capture-string-utf8"
            details["analysis_session"] = policy.session_id or policy.engagement.http_permissions.session_id
        return self.capture(action, capture.status or 0, body,
            complete=capture.response_complete is True and capture.status is not None and len(body) < 65536,
            owner=owner or {}, source_kind="imported-capture", producer="scoped-capture-bridge",
            response_headers=[(h.name, h.value) for h in capture.response_headers or []],
            source_details=details, retain_body=trusted)

    def register_verifier(self, candidate_class: str, verifier: Callable) -> None:
        # Đăng ký bộ xác minh cho đường cũ hoặc chẩn đoán, không làm cổng nhận kết quả mới.
        self._verifiers[candidate_class] = verifier

    def verify(self, candidate, references: tuple[str, ...], observation_ids: list[str], epoch: str,
               *, validation_binding: tuple[str, str] | None = None) -> VerifiedResult | None:
        verifier = self._verifiers.get(candidate.candidate_class)
        if verifier is None or not observation_ids or len(set(observation_ids)) != len(observation_ids):
            return None
        items = tuple(self._items[key] for key in observation_ids if key in self._items)
        if len(items) != len(observation_ids) or any(not item.complete or item.epoch != epoch for item in items):
            return None
        if validation_binding is not None and any(
            (item.candidate_id, item.probe_binding) != validation_binding for item in items
        ):
            return None
        endpoint = (candidate.endpoint or "").split(" ")[-1]
        path = urlsplit(endpoint).path
        from src.target.origin import HTTPOrigin
        for item in items:
            if candidate.target and HTTPOrigin.from_url(item.url) != HTTPOrigin.from_url(candidate.target):
                return None
            if path and urlsplit(item.url).path != path:
                return None
            if candidate.method and item.method != candidate.method:
                return None
        result = verifier(candidate, items)
        if result is not None and result.observation_ids == tuple(observation_ids) and result.outcome in {"confirmed", "not-confirmed"}:
            self._results[candidate.id] = (epoch, references, result, self.candidate_identity(candidate))
            self._historical.discard(candidate.id)
            self.persist()
            return result
        return None

    def invalidate_result(self, candidate_id: str) -> None:
        # Lượt xác minh tin cậy mới không được tái dùng chứng nhận kết luận của lượt trước.
        old_results, old_historical = self._results.copy(), self._historical.copy()
        self._results.pop(candidate_id, None)
        self._historical.discard(candidate_id)
        try:
            self.persist()
        except BaseException:
            self._results, self._historical = old_results, old_historical
            raise

    def result(self, candidate_id: str, references: tuple[str, ...], epoch: str, candidate=None) -> VerifiedResult | None:
        entry = self._results.get(candidate_id)
        if entry is None or (entry[0] != epoch and candidate_id not in self._historical) or entry[1] != references:
            return None
        if candidate is not None and entry[3] != self.candidate_identity(candidate):
            return None
        if any(key not in self._items for key in entry[2].observation_ids):
            return None
        return entry[2]

    def begin_review(self, candidate_id: str) -> str:
        # Tạo vé rà soát tạm thời; chỉ lượt rà soát mới nhất được chốt kết luận.
        ticket = uuid.uuid4().hex
        self._reviews[candidate_id] = ticket
        return ticket

    def review_is_current(self, candidate_id: str, ticket: str) -> bool:
        return self._reviews.get(candidate_id) == ticket

    def finish_review(self, candidate_id: str, ticket: str) -> None:
        if self.review_is_current(candidate_id, ticket):
            self._reviews.pop(candidate_id)
