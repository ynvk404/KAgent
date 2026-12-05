# Dựng ngữ cảnh chỉ đọc từ bản ghi chuẩn và các kho Runtime hiện tại.
# Không lưu ngữ cảnh này vào phiên; dữ liệu còn đọc được không đồng nghĩa được cấp quyền hay có bằng chứng.
# Bên thực thi vẫn phải kiểm tra yêu cầu thực tế qua các cổng hiện có.
from __future__ import annotations

from dataclasses import dataclass
from email.message import Message
import json
import re
from typing import Any, TYPE_CHECKING
from urllib.parse import urljoin, urlsplit

import httpx

from src.engagement.state import OutOfScopeError
from src.permission.permission import UserControlledRefusal
from src.tools.http.request_builder import _raw_capture
from src.workflow.state import (
    WorkflowState, candidate_origin, normalize_media_type, normalize_target_origin,
)

if TYPE_CHECKING:
    from src.tools.http.http_tool import HTTPTool


@dataclass(frozen=True)
class ValidationContext:
    """Transient snapshot; canonical records remain the only recorded truth."""

    fields: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        from copy import deepcopy
        return deepcopy(self.fields)


def without_transient_validation_context(content: str, *, truncated: bool = False) -> str:
    # Loại ngữ cảnh xác minh tạm thời trước khi lưu hoặc cắt ngắn phản hồi.
    # Nếu biểu diễn lỗi không tách được phần tạm thời, bỏ biểu diễn đó để tránh giữ lời xác nhận thiếu căn cứ.
    omitted = "[Workflow response omitted: transient runtime context could not be separated safely. Retrieve canonical records and re-derive runtime availability.]"

    def carries_view(text: str) -> bool:
        # Nhận cả khóa bị mã hóa escape trong phản hồi lỗi hoặc mới giải mã một phần.
        decoded = re.sub(r"\\+u([0-9a-fA-F]{4})", lambda match: chr(int(match[1], 16)), text)
        return "validation_context" in decoded

    def clean(value: Any, depth: int, *, canonical: bool = False) -> tuple[Any, bool]:
        if depth > 32:
            raise ValueError("response nesting exceeds omission limit")
        if isinstance(value, dict):
            result = {}
            changed = "validation_context" in value
            for key, child in value.items():
                if key == "validation_context":
                    continue
                # Mẫu yêu cầu và tín hiệu là dữ liệu chưa tin cậy, không phải lớp bao phản hồi công cụ.
                # Giữ nguyên tham số thật có tên validation_context trong các bản ghi này.
                if canonical and (key in {"request_template", "sample_payload"} and isinstance(child, str)
                                  or key == "signals" and isinstance(child, list)
                                  and all(isinstance(item, str) for item in child)):
                    result[key] = child
                    continue
                record = (key in {"candidate", "input"} and isinstance(child, dict)
                          and isinstance(child.get("id"), str)
                          and ("candidate_class" in child or "objective_id" in child))
                result[key], child_changed = clean(child, depth + 1, canonical=record)
                changed |= child_changed
            return result, changed
        if isinstance(value, list):
            result = []
            changed = False
            for child in value:
                child, child_changed = clean(child, depth + 1)
                result.append(child)
                changed |= child_changed
            return result, changed
        if (isinstance(value, str) and carries_view(value)
                and (value.lstrip().startswith(("{", "[", '"', "```"))
                     or re.search(r'''["']validation_context["']''', value))):
            result = strip(value, depth + 1)
            return result, result != value
        return value, False

    def strip(text: str, depth: int) -> str:
        try:
            payload = json.loads(text)
        except (TypeError, ValueError):
            if not carries_view(text):
                return text
            # Giữ văn bản và dấu khối mã bao quanh JSON hoàn chỉnh.
            for match in re.finditer(r"[\[{]", text):
                try:
                    payload, end = json.JSONDecoder().raw_decode(text, match.start())
                except ValueError:
                    continue
                prefix, suffix = text[:match.start()], text[end:]
                if carries_view(prefix) or carries_view(suffix):
                    continue
                payload, changed = clean(payload, depth + 1)
                if changed:
                    return prefix + json.dumps(payload, ensure_ascii=False, indent=2) + suffix
            return omitted
        payload, changed = clean(payload, depth + 1)
        return json.dumps(payload, ensure_ascii=False, indent=2) if changed else text

    try:
        if not carries_view(content):
            # Bản bị cắt có thể mất khóa sở hữu nhưng còn các mảnh dữ liệu khả dụng.
            # Không thể phục hồi ranh giới ngữ nghĩa an toàn chỉ từ văn bản này.
            return omitted if truncated else content
        return strip(content, 0)
    except (ValueError, RecursionError):
        return omitted


def _url(origin: str | None, endpoint: str | None) -> str | None:
    if not origin or not endpoint:
        return None
    resolved = urljoin(origin + "/", endpoint)
    if normalize_target_origin(resolved) != origin:
        raise ValueError("endpoint differs from context origin")
    return resolved


def _enriched_content_type(known: set[str]) -> set[str]:
    # Chọn Content-Type đã có chỉ khi mọi tham số đã biết thống nhất.
    # Không tự ghép một Content-Type mới có thể được dùng để thực thi.
    if len(known) < 2 or len({normalize_media_type(value) for value in known}) != 1:
        return known
    parsed: dict[str, dict[str, str]] = {}
    combined: dict[str, str] = {}
    for value in sorted(known):
        message = Message()
        message["content-type"] = value
        params = dict((message.get_params() or [])[1:])
        if any(name in combined and combined[name] != parameter for name, parameter in params.items()):
            return known
        combined.update(params)
        parsed[value] = params
    exact = [value for value, params in parsed.items() if params == combined]
    return {min(exact)} if exact else known


def resolve_validation_context(
    state: WorkflowState, candidate_id: str, *, target: str | None = None,
    http_tool: HTTPTool | None = None,
) -> ValidationContext:
    # Đối chiếu các liên kết ngược tương thích để dựng ngữ cảnh xác minh.
    # Giữ thông tin chưa rõ là None và ẩn trường mâu thuẫn; không tự chọn Input hoặc bịa yêu cầu còn thiếu.
    candidate = state.candidates.get(candidate_id)
    if candidate is None:
        raise ValueError("unknown candidate")
    objective = state.objective
    origin = candidate_origin(candidate.target)
    if origin is not None and candidate_origin(target) not in (None, origin):
        raise ValueError("candidate differs from active target origin")
    if objective is not None:
        if (objective.mode == "candidate_validation" and objective.candidate_id != candidate_id
                or objective.mode != "candidate_validation" and candidate.objective_id != objective.id):
            raise ValueError("candidate differs from active objective")
        if objective.target_origin is not None and origin != objective.target_origin:
            raise ValueError("candidate differs from active objective origin")

    limitations: list[str] = []
    if origin is None:
        limitations.append("target_origin_unknown")
    conflicts: set[str] = set()
    names = ("method", "endpoint", "parameter", "location", "content_type",
             "baseline_request_ref", "auth_context_ref")
    values: dict[str, set[str]] = {name: set() for name in (*names, "sample_payload")}

    def add(record: Any) -> None:
        for name in values:
            value = getattr(record, name, None)
            if value is None:
                continue
            if name == "endpoint":
                try:
                    value = _url(origin, value) if origin else value
                except ValueError:
                    conflicts.add(name)
                    continue
            elif name == "location":
                value = value.lower()
            if value is not None:
                values[name].add(value)

    add(candidate)
    linked = sorted((item for item in state.attack_surface_inputs.values()
                     if candidate_id in item.candidate_ids), key=lambda item: item.id)
    compatible = []
    for item in linked:
        try:
            state.validate_input_candidate(item.id, candidate)
        except ValueError:
            # Không để lộ mẫu và tham chiếu từ Input không tương thích.
            # Ghi rõ xung đột thay vì ngầm dùng lại thông tin hình dạng của Candidate.
            limitations.append("incompatible_linked_input")
            conflicts.update(values)
            continue
        compatible.append(item)
        add(item)
    if objective is not None and objective.mode == "whole_target" and not linked:
        limitations.append("canonical_input_not_linked")

    resolved: dict[str, Any] = {}
    for name, known in values.items():
        if name == "content_type":
            known = _enriched_content_type(known)
        if len(known) > 1:
            conflicts.add(name)
        resolved[name] = next(iter(known)) if len(known) == 1 and name not in conflicts else None
    if conflicts:
        limitations.append("ambiguous_context")
    for name in ("method", "endpoint", "parameter", "location"):
        if resolved[name] is None:
            limitations.append(f"{name}_unknown")
    # Yêu cầu chính xác cần thống nhất cả charset và boundary, không chỉ loại nội dung cơ sở.
    fields: dict[str, Any] = {
        "candidate_id": candidate.id,
        "objective_id": candidate.objective_id,
        "target": candidate.target,
        "target_origin": origin,
        "input_ids": [item.id for item in compatible],
        "resolution": "ambiguous" if conflicts else "resolved" if compatible else "candidate_only",
        **resolved,
        "url": _url(origin, resolved["endpoint"]),
        "media_type": normalize_media_type(resolved["content_type"]),
        "sample_state": ("ambiguous" if "sample_payload" in conflicts else
                         "known_sanitized" if resolved["sample_payload"] is not None else "unknown"),
        "request_template": candidate.request_template,
        "template_state": ("explicit_mutation" if candidate.request_template
                           and "{INJECTION_POINT}" in candidate.request_template
                           else "known_sanitized" if candidate.request_template else "unknown"),
        "provenance": {"source_skill": candidate.source_skill, "source_ref": candidate.source_ref},
        "hypothesis": {"candidate_class": candidate.candidate_class, "test_case": candidate.test_case,
                       "signals": list(candidate.signals), "priority": candidate.priority},
        "conflicting_fields": sorted(conflicts),
        "limitations": limitations,
    }
    baseline, auth = _runtime_availability(state, candidate_id, fields, http_tool)
    fields["baseline"] = baseline
    fields["auth"] = auth
    return ValidationContext(fields)


def _availability(state: str, *, reason: str | None = None) -> dict[str, Any]:
    return {"state": state, "available": state == "available", "reason": reason}


def _runtime_availability(
    state: WorkflowState, candidate_id: str, fields: dict[str, Any], tool: HTTPTool | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    ref, identity = fields["baseline_request_ref"], fields["auth_context_ref"]
    baseline = _availability("missing" if ref is None else "unavailable", reason=None if ref is None else "runtime_missing")
    auth = _availability("unknown" if identity is None else "unavailable", reason=None if identity is None else "runtime_missing")
    if fields["resolution"] == "ambiguous":
        return (_availability("unavailable", reason="ambiguous_context"),
                _availability("unavailable", reason="ambiguous_context"))
    if tool is None:
        return baseline, auth
    if tool.workflow is not state or normalize_target_origin(tool.target.base_url()) != fields["target_origin"]:
        return (_availability("unavailable", reason="runtime_context_mismatch"),
                _availability("unavailable", reason="runtime_context_mismatch"))
    tool.permissions.sync_target()
    tool.context_store.sync_target(tool.target.revision, tool.engagement.revision, tool.permissions.epoch)
    captured_headers: httpx.Headers | None = None
    capture_has_credentials = False
    runtime_url = fields["url"]
    if ref:
        try:
            row = tool.capture_store.resolve_baseline(ref) if tool.capture_store is not None else None
            if row is None:
                baseline = _availability("stale_or_unbound", reason="recapture_required")
            else:
                try:
                    method, url, headers, _ = _raw_capture(row)
                except (ValueError, UnicodeError, TypeError):
                    baseline = _availability("incomplete_or_unsupported", reason="recapture_required")
                else:
                    tool._require_scope(url)
                    parsed_url = urlsplit(url)
                    parsed_endpoint = urlsplit(runtime_url) if runtime_url is not None else None
                    captured_headers = httpx.Headers(headers)
                    linked = [item for item in state.attack_surface_inputs.values() if candidate_id in item.candidate_ids]
                    candidate = state.candidates[candidate_id]
                    provenance_matches = (state.objective is None or state.objective.mode != "whole_target" or
                                          bool(linked) and all(item.baseline_request_ref == ref and item.auth_context_ref == identity
                                                               and item.source_ref == candidate.source_ref for item in linked))
                    if (parsed_url.username or parsed_url.password
                            or captured_headers.get("content-encoding", "identity").lower() != "identity"):
                        baseline = _availability("incomplete_or_unsupported", reason="recapture_required")
                        captured_headers = None
                    elif (normalize_target_origin(url) != fields["target_origin"]
                            or fields["method"] is not None and method != fields["method"]
                            or parsed_endpoint is not None and
                            (parsed_url.path, parsed_url.query) != (parsed_endpoint.path, parsed_endpoint.query)
                            or fields["media_type"] is not None and
                            normalize_media_type(captured_headers.get("content-type")) != fields["media_type"]
                            or getattr(row, "auth_context_ref", None) not in (None, identity)
                            or not provenance_matches):
                        baseline = _availability("unavailable", reason="binding_mismatch")
                        captured_headers = None
                    else:
                        _, captured_request, captured_source = tool.captured_baseline(candidate)
                        capture_has_credentials = bool(captured_source.credential_digest)
                        captured_headers = captured_request.headers
                        runtime_url = url
                        baseline = _availability("available")
        except (ValueError, OutOfScopeError, UserControlledRefusal):
            baseline = _availability("unavailable", reason="capture_access_denied")
        # Dữ liệu capture còn lưu không cấp quyền đọc; bên thực thi vẫn hỏi quyền capture riêng.
        if baseline["available"] and captured_headers is not None:
            if capture_has_credentials:
                auth = _availability("available", reason="captured_credentials_require_permission")
            elif identity:
                auth = _availability("unavailable", reason="captured_credentials_missing")
            return baseline, auth
    if identity and runtime_url:
        try:
            tool._require_scope(runtime_url)
            # Chỉ kiểm tra có thông tin xác thực; không chuẩn bị hành động hoặc suy phương thức thiếu.
            # Quy tắc đường dẫn, secure và thời hạn cookie vẫn được áp dụng.
            request = httpx.Request(fields["method"] or "HEAD", runtime_url)
            cookie = tool.context_store.cookie_for(request, identity)
            authorization = tool.context_store.authorization_for(request, identity)
            auth = _availability("available" if cookie or authorization else "unavailable",
                                 reason=None if cookie or authorization else "live_identity_missing_or_expired")
        except (ValueError, OutOfScopeError, UserControlledRefusal):
            auth = _availability("unavailable", reason="identity_context_unavailable")
    elif identity:
        auth = _availability("unavailable", reason="endpoint_unknown")
    return baseline, auth
