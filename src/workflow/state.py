from __future__ import annotations

import asyncio
import hashlib
import json
import re
import uuid
import threading
from dataclasses import fields
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, TypeGuard, cast
from urllib.parse import urljoin, urlsplit

from src.skills.registry import normalize_candidate_class, normalize_metadata_name
from src.redaction.redact import (
    apply as redact,
    redact_payload,
    redact_request_context,
)
from src.target.origin import HTTPOrigin
from src.target.input_admission import admit_input_fields, canonical_endpoint
from .discovery.inventory import EndpointRecord, SourceRecord, ProvenanceRecord
from .evidence.artifacts import EvidenceArtifact
from .planning.goals import GoalStatus, RequestedGoal


CandidateStatus = Literal[
    "new",
    "queued",
    "validating",
    "validated",
    "deferred",
    "dismissed",
]
CandidatePriority = Literal["high", "medium", "low"]
WorkflowMode = Literal["direct", "candidate_validation", "whole_target"]
InputDisposition = Literal["pending", "analyzed", "dropped", "blocked"]
WorkflowPhase = Literal["recon", "enumeration", "input_analysis"]
# observed là ghi nhận chưa được chứng thực; chỉ bộ tiếp nhận gốc được xác nhận performed.
PhaseCoverageStatus = Literal[
    "performed", "observed", "skipped", "not_applicable", "failed", "cancelled"
]
CleanupState = Literal[
    "not-required", "unknown", "not-attempted", "pending", "succeeded", "failed", "requires-user-action"
]

WORKFLOW_MODES = frozenset({"direct", "candidate_validation", "whole_target"})
INPUT_DISPOSITIONS = frozenset({"pending", "analyzed", "dropped", "blocked"})
WORKFLOW_PHASES = frozenset({"recon", "enumeration", "input_analysis"})
PHASE_COVERAGE_STATUSES = frozenset(
    {"performed", "observed", "skipped", "not_applicable", "failed", "cancelled"}
)
CLEANUP_STATES = frozenset(
    {"not-required", "unknown", "not-attempted", "pending", "succeeded", "failed", "requires-user-action"}
)
PHASE_COVERAGE_DIMENSIONS: dict[str, tuple[str, ...]] = {
    "recon": (
        "target_resolution", "reachability", "http_fingerprint", "service_discovery",
    ),
    "enumeration": (
        "html_navigation", "standard_metadata", "api_documentation",
        "javascript_endpoint_extraction", "browser_burp_capture",
        "active_content_discovery",
    ),
}
REQUIRED_WHOLE_TARGET_PHASES = ("recon", "enumeration", "input_analysis")

ValidationOutcome = Literal[
    "confirmed",
    "not-confirmed",
    "blocked",
    "insufficient-evidence",
    "deferred",
    "browser-required",
    "authorization-required",
]

CANDIDATE_STATUSES: frozenset[str] = frozenset(
    {"new", "queued", "validating", "validated", "deferred", "dismissed"}
)
VALIDATION_OUTCOMES: frozenset[str] = frozenset(
    {
        "confirmed",
        "not-confirmed",
        "blocked",
        "insufficient-evidence",
        "deferred",
        "browser-required",
        "authorization-required",
    }
)

_MAX_SIGNALS = 12
_MAX_REFS = 20
_MAX_TECHNIQUES = 12
_MAX_ITEM_LENGTH = 500
_MAX_NOTES_LENGTH = 1000
_MAX_REQUEST_CONTEXT_LENGTH = 4000


def _text(value: Any, *, limit: int = _MAX_ITEM_LENGTH) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("expected a string")
    normalized = " ".join(redact(" ".join(value.split())).split())
    bounded = normalized[:limit].rstrip()
    # Giới hạn độ dài có thể cắt giữa dấu che bí mật; giữ tiền tố ổn định khi khôi phục nhiều lần.
    # Mỗi lần thử chỉ rút ngắn nội dung, không bổ sung bí mật hay trường dữ liệu.
    while bounded:
        restored = " ".join(redact(bounded).split())
        if restored == bounded:
            break
        common = 0
        for left, right in zip(bounded, restored):
            if left != right:
                break
            common += 1
        bounded = bounded[:min(common, len(bounded) - 1)].rstrip()
    return bounded or None


def _request_context(value: Any, content_type: str | None = None, *, location: str | None = None) -> str | None:
    # Giữ khung yêu cầu ngắn gọn mà không làm mất cấu trúc của nó.
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("expected a string")
    normalized = redact_request_context(value, content_type, location=location)
    if len(normalized) > _MAX_REQUEST_CONTEXT_LENGTH:
        raise ValueError(
            f"request context must be at most {_MAX_REQUEST_CONTEXT_LENGTH} characters"
        )
    return normalized or None


def _strings(value: Any, *, maximum: int) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("expected a list of strings")
    result: list[str] = []
    for raw in value:
        item = _text(raw)
        if item and item not in result:
            result.append(item)
        if len(result) == maximum:
            break
    return result


def _method(value: Any) -> str | None:
    method = _text(value, limit=24)
    return method.upper() if method else None


def normalize_candidate_target(value: Any) -> str | None:
    target = _text(value)
    return target.lower().rstrip("/") if target else None


def normalize_target_origin(value: Any) -> str | None:
    text = _text(value)
    if not text:
        return None
    try:
        return HTTPOrigin.from_url(text).as_url()
    except ValueError as exc:
        raise ValueError("target_origin must be an HTTP origin") from exc


def normalize_media_type(value: str | None) -> str | None:
    # Chuẩn hóa loại nội dung để nhận diện hình dạng yêu cầu; không suy từ phần thân.
    return value.split(";", 1)[0].strip().lower() or None if value else None


def _identity_payload(
    *,
    target: str | None,
    method: str | None,
    endpoint: str | None,
    parameter: str | None,
    location: str | None,
    candidate_class: str,
    test_case: str | None = None,
) -> dict[str, str]:
    payload = {
        "target": normalize_candidate_target(target) or "",
        "method": (method or "").strip().upper(),
        "endpoint": (endpoint or "").strip(),
        "parameter": (parameter or "").strip(),
        "location": (location or "").strip().lower(),
        "candidate_class": normalize_candidate_class(candidate_class),
    }
    # Giữ định danh của phiên cũ khi chưa phân biệt trường hợp kiểm thử riêng.
    if test_case:
        payload["test_case"] = test_case.strip().lower()
    return payload


def candidate_fingerprint(
    *,
    target: str | None = None,
    method: str | None = None,
    endpoint: str | None = None,
    parameter: str | None = None,
    location: str | None = None,
    candidate_class: str,
    test_case: str | None = None,
    objective_id: str | None = None,
    auth_context_ref: str | None = None,
    baseline_request_ref: str | None = None,
    content_type: str | None = None,
) -> str:
    payload = _identity_payload(
        target=target,
        method=method,
        endpoint=endpoint,
        parameter=parameter,
        location=location,
        candidate_class=candidate_class,
        test_case=test_case,
    )
    if objective_id:
        payload["objective_id"] = objective_id.strip()
    if auth_context_ref:
        payload["auth_context_ref"] = auth_context_ref.strip()
    if baseline_request_ref:
        payload["baseline_request_ref"] = baseline_request_ref.strip()
    media_type = normalize_media_type(content_type)
    if media_type:
        payload["media_type"] = media_type
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:20]
    return f"cand_{digest}"


# ===== CANDIDATE VÀ ĐỊNH DANH YÊU CẦU =====
# Biểu diễn đối tượng nghi vấn cần được xác minh
@dataclass(slots=True)
class Candidate:
    candidate_class: str
    id: str = ""
    target: str | None = None
    endpoint: str | None = None
    method: str | None = None
    parameter: str | None = None
    location: str | None = None
    test_case: str | None = None
    priority: CandidatePriority | None = None
    signals: list[str] = field(default_factory=list)
    baseline_request_ref: str | None = None
    auth_context_ref: str | None = None
    source_skill: str | None = None
    objective_id: str | None = None
    status: CandidateStatus = "new"
    content_type: str | None = None
    # Bản ghi mới suy định danh từ dữ liệu; chuỗi rỗng cố định định danh cũ hoặc chưa rõ.
    # Bổ sung ngữ cảnh sau này không được đổi định danh làm đứt liên kết.
    identity_media_type: str | None = None
    request_template: str | None = None
    source_ref: str | None = None
    # Phụ thuộc đã khai báo khác với Candidate chưa chạy hoặc chưa được hỗ trợ.
    # Đây là trạng thái mô tả của phiên, không cấp quyền thực thi.
    deferred_reason: str | None = None
    # Agent có thể tìm thêm yêu cầu trước xác minh; bước này độc lập với phân loại Input.
    # Công việc dự kiến không phải Evidence hay căn cứ cấp quyền.
    discovery_next_step: str | None = None
    # Runtime gắn lượt gọi công cụ để LLM đối chiếu kết quả sau đó.
    # Tham chiếu này chưa chứng thực ngữ cảnh yêu cầu hoặc kết quả tìm kiếm.
    discovery_attempt_ref: str | None = None

    def __post_init__(self) -> None:
        self.candidate_class = normalize_candidate_class(self.candidate_class)
        if not self.candidate_class:
            raise ValueError("candidate_class is required")
        self.target = normalize_candidate_target(self.target)
        self.endpoint = _text(self.endpoint)
        self.method = _method(self.method)
        self.parameter = _text(self.parameter)
        self.location = _text(self.location, limit=80)
        self.test_case = _text(self.test_case, limit=120)
        if self.priority is not None and self.priority not in {"high", "medium", "low"}:
            raise ValueError("priority must be high, medium, or low")
        self.signals = _strings(self.signals, maximum=_MAX_SIGNALS)
        self.baseline_request_ref = _text(self.baseline_request_ref)
        self.auth_context_ref = _text(self.auth_context_ref)
        self.content_type = _text(self.content_type, limit=200)
        if self.identity_media_type is None:
            self.identity_media_type = normalize_media_type(self.content_type) or ""
        elif not isinstance(self.identity_media_type, str):
            raise ValueError("identity_media_type must be a string")
        else:
            self.identity_media_type = normalize_media_type(self.identity_media_type) or ""
        if self.identity_media_type and self.identity_media_type != normalize_media_type(self.content_type):
            raise ValueError("media identity conflicts with content_type")
        self.request_template = _request_context(
            self.request_template, self.content_type, location=self.location
        )
        self.source_ref = _text(self.source_ref)
        self.deferred_reason = _text(self.deferred_reason)
        self.discovery_next_step = _text(self.discovery_next_step, limit=600)
        self.discovery_attempt_ref = (_text(self.discovery_attempt_ref, limit=200)
                                      if self.discovery_next_step else None)
        self.source_skill = (
            normalize_metadata_name(self.source_skill) if self.source_skill else None
        )
        self.objective_id = _text(self.objective_id, limit=80)
        if not is_candidate_status(self.status):
            raise ValueError(f"unknown candidate status: {self.status}")

        stable_id = candidate_fingerprint(
            target=self.target,
            method=self.method,
            endpoint=self.endpoint,
            parameter=self.parameter,
            location=self.location,
            candidate_class=self.candidate_class,
            test_case=self.test_case,
            objective_id=self.objective_id,
            auth_context_ref=self.auth_context_ref,
            baseline_request_ref=self.baseline_request_ref,
            content_type=self.identity_media_type,
        )
        if self.id and self.id != stable_id:
            legacy_id = candidate_fingerprint(
                target=self.target, method=self.method, endpoint=self.endpoint,
                parameter=self.parameter, location=self.location,
                candidate_class=self.candidate_class, test_case=self.test_case,
                objective_id=self.objective_id,
            )
            bound_legacy_id = candidate_fingerprint(
                target=self.target, method=self.method, endpoint=self.endpoint,
                parameter=self.parameter, location=self.location,
                candidate_class=self.candidate_class, test_case=self.test_case,
                objective_id=self.objective_id, auth_context_ref=self.auth_context_ref,
                baseline_request_ref=self.baseline_request_ref,
            )
            if self.id not in {legacy_id, bound_legacy_id}:
                raise ValueError("candidate id does not match its semantic fingerprint")
            self.identity_media_type = ""
            return
        self.id = stable_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "candidate_class": self.candidate_class,
            "target": self.target,
            "endpoint": self.endpoint,
            "method": self.method,
            "parameter": self.parameter,
            "location": self.location,
            "test_case": self.test_case,
            "priority": self.priority,
            "signals": list(self.signals),
            "baseline_request_ref": self.baseline_request_ref,
            "auth_context_ref": self.auth_context_ref,
            "content_type": self.content_type,
            "identity_media_type": self.identity_media_type,
            "request_template": self.request_template,
            "source_ref": self.source_ref,
            "source_skill": self.source_skill,
            "objective_id": self.objective_id,
            "status": self.status,
            **({"deferred_reason": self.deferred_reason} if self.deferred_reason is not None else {}),
            **({"discovery_next_step": self.discovery_next_step} if self.discovery_next_step is not None else {}),
            **({"discovery_attempt_ref": self.discovery_attempt_ref} if self.discovery_attempt_ref is not None else {}),
        }

    @classmethod
    def from_dict(cls, value: Any) -> Candidate | None:
        if not isinstance(value, dict) or not isinstance(value.get("candidate_class"), str):
            return None
        try:
            return cls(
                id=value.get("id", "") if isinstance(value.get("id", ""), str) else "",
                candidate_class=value["candidate_class"],
                target=value.get("target"),
                endpoint=value.get("endpoint"),
                method=value.get("method"),
                parameter=value.get("parameter"),
                location=value.get("location"),
                test_case=value.get("test_case"),
                priority=value.get("priority"),
                signals=value.get("signals", []),
                baseline_request_ref=value.get("baseline_request_ref"),
                auth_context_ref=value.get("auth_context_ref"),
                content_type=value.get("content_type"),
                identity_media_type=value.get("identity_media_type", ""),
                request_template=value.get("request_template"),
                source_ref=value.get("source_ref"),
                source_skill=value.get("source_skill"),
                objective_id=value.get("objective_id"),
                status=value.get("status", "new"),
                deferred_reason=value.get("deferred_reason"),
                discovery_next_step=value.get("discovery_next_step"),
                discovery_attempt_ref=value.get("discovery_attempt_ref"),
            )
        except (TypeError, ValueError):
            return None


@dataclass(slots=True)
class WorkflowObjective:
    id: str
    mode: WorkflowMode
    target_origin: str | None
    candidate_id: str | None = None
    requested_goals: list[RequestedGoal] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.id = _text(self.id, limit=80) or ""
        if not self.id:
            raise ValueError("objective id is required")
        if self.mode not in WORKFLOW_MODES:
            raise ValueError(f"unknown workflow mode: {self.mode}")
        self.target_origin = normalize_target_origin(self.target_origin)
        self.candidate_id = _text(self.candidate_id, limit=80)
        if self.mode == "whole_target" and self.target_origin is None:
            raise ValueError("whole-target objective requires target_origin")
        if self.mode == "candidate_validation" and not self.candidate_id:
            raise ValueError("candidate-validation objective requires candidate_id")
        unique_goals: list[RequestedGoal] = []
        seen_classes: set[str] = set()
        for goal in self.requested_goals:
            if goal.candidate_class not in seen_classes:
                unique_goals.append(goal)
                seen_classes.add(goal.candidate_class)
        self.requested_goals = unique_goals

    def add_requested_goal(self, candidate_class: str) -> RequestedGoal:
        canonical = normalize_candidate_class(candidate_class)
        for goal in self.requested_goals:
            if goal.candidate_class == canonical:
                return goal
        goal = RequestedGoal(candidate_class=canonical)
        self.requested_goals.append(goal)
        return goal

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "mode": self.mode,
            "target_origin": self.target_origin,
            "candidate_id": self.candidate_id,
            "requested_goals": [goal.to_dict() for goal in self.requested_goals],
        }

    @classmethod
    def from_dict(cls, value: Any) -> WorkflowObjective | None:
        if not isinstance(value, dict):
            return None
        from src.workflow.planning.goals import RequestedGoalsLoadError

        # Thiếu trường là phiên cũ; nếu đã có trường thì không được âm thầm bỏ công việc bị lỗi.
        goals: list[RequestedGoal] = []
        if "requested_goals" in value:
            raw_goals = value["requested_goals"]
            if not isinstance(raw_goals, list):
                raise RequestedGoalsLoadError("malformed requested goals: expected a list")
            seen_classes: set[str] = set()
            for raw_goal in raw_goals:
                goal = RequestedGoal.from_dict(raw_goal)
                if goal is None:
                    raise RequestedGoalsLoadError("malformed requested goals: invalid goal record")
                if goal.candidate_class in seen_classes:
                    raise RequestedGoalsLoadError("malformed requested goals: duplicate canonical class")
                seen_classes.add(goal.candidate_class)
                goals.append(goal)
        try:
            objective_id = value.get("id")
            mode = value.get("mode")
            if not isinstance(objective_id, str) or not isinstance(mode, str):
                if "requested_goals" in value:
                    raise RequestedGoalsLoadError("malformed requested goals: invalid owning objective")
                return None
            return cls(
                id=objective_id,
                mode=mode,  # type: ignore[arg-type]
                target_origin=value.get("target_origin"),
                candidate_id=value.get("candidate_id"),
                requested_goals=goals,
            )
        except (TypeError, ValueError):
            if "requested_goals" in value:
                raise RequestedGoalsLoadError("malformed requested goals: invalid owning objective") from None
            return None


def attack_surface_input_fingerprint(
    *,
    objective_id: str,
    target_origin: str,
    method: str | None,
    endpoint: str | None,
    parameter: str | None,
    location: str | None,
    input_type: str | None,
    auth_context_ref: str | None = None,
    baseline_request_ref: str | None = None,
    content_type: str | None = None,
) -> str:
    payload = {
        "objective_id": objective_id.strip(),
        "target_origin": normalize_target_origin(target_origin) or "",
        "method": (method or "").strip().upper(),
        "endpoint": (endpoint or "").strip(),
        "parameter": (parameter or "").strip(),
        "location": (location or "").strip().lower(),
        "input_type": (input_type or "").strip().lower(),
    }
    if auth_context_ref:
        payload["auth_context_ref"] = auth_context_ref.strip()
    if baseline_request_ref:
        payload["baseline_request_ref"] = baseline_request_ref.strip()
    media_type = normalize_media_type(content_type)
    if media_type:
        payload["media_type"] = media_type
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:20]
    return f"input_{digest}"


# ===== ĐẦU VÀO VÀ TIẾN ĐỘ KHÁM PHÁ =====
# Biểu diễn một điểm đầu vào của bề mặt kiểm thử
@dataclass(slots=True)
class AttackSurfaceInput:
    objective_id: str
    target_origin: str
    method: str | None = None
    endpoint: str | None = None
    parameter: str | None = None
    location: str | None = None
    input_type: str | None = None
    disposition: InputDisposition = "pending"
    candidate_ids: list[str] = field(default_factory=list)
    disposition_reason: str | None = None
    disposition_transitions: list[str] = field(default_factory=list)
    id: str = ""
    content_type: str | None = None
    # Bản ghi mới suy định danh; chuỗi rỗng giữ định danh cũ kể cả khi bổ sung ngữ cảnh.
    identity_media_type: str | None = None
    sample_payload: str | None = None
    baseline_request_ref: str | None = None
    auth_context_ref: str | None = None
    source_ref: str | None = None

    def __post_init__(self) -> None:
        # Khôi phục bản ghi có định danh giữ cách biểu diễn lịch sử.
        # Bản ghi mới phải kiểm tra metadata chính xác trước khi che dữ liệu và tính định danh.
        if not self.id:
            for name, value in admit_input_fields({name: getattr(self, name) for name in (
                "objective_id", "target_origin", "method", "endpoint", "parameter", "location",
                "input_type", "content_type", "baseline_request_ref", "auth_context_ref", "source_ref",
            )}).items():
                setattr(self, name, value)
        self.objective_id = _text(self.objective_id, limit=80) or ""
        if not self.objective_id:
            raise ValueError("objective_id is required")
        self.target_origin = normalize_target_origin(self.target_origin) or ""
        if not self.target_origin:
            raise ValueError("target_origin is required")
        self.method = _method(self.method)
        self.endpoint = _text(self.endpoint)
        self.parameter = _text(self.parameter)
        self.location = _text(self.location, limit=80)
        if self.location:
            self.location = self.location.lower()
        self.input_type = _text(self.input_type, limit=80)
        if self.input_type:
            self.input_type = self.input_type.lower()
        self.content_type = _text(self.content_type, limit=200)
        if self.identity_media_type is None:
            self.identity_media_type = normalize_media_type(self.content_type) or ""
        elif not isinstance(self.identity_media_type, str):
            raise ValueError("identity_media_type must be a string")
        else:
            self.identity_media_type = normalize_media_type(self.identity_media_type) or ""
        if self.identity_media_type and self.identity_media_type != normalize_media_type(self.content_type):
            raise ValueError("media identity conflicts with content_type")
        self.sample_payload = _request_context(self.sample_payload, self.content_type, location=self.location)
        self.baseline_request_ref = _text(self.baseline_request_ref)
        self.auth_context_ref = _text(self.auth_context_ref)
        self.source_ref = _text(self.source_ref)
        if self.disposition not in INPUT_DISPOSITIONS:
            raise ValueError(f"unknown input disposition: {self.disposition}")
        self.candidate_ids = _strings(self.candidate_ids, maximum=_MAX_REFS)
        self.disposition_reason = _text(self.disposition_reason, limit=300)
        self.disposition_transitions = _strings(
            self.disposition_transitions, maximum=20
        )
        if self.disposition in {"dropped", "blocked"} and not self.disposition_reason:
            raise ValueError(f"{self.disposition} disposition requires a reason")
        stable_id = attack_surface_input_fingerprint(
            objective_id=self.objective_id,
            target_origin=self.target_origin,
            method=self.method,
            endpoint=self.endpoint,
            parameter=self.parameter,
            location=self.location,
            input_type=self.input_type,
            auth_context_ref=self.auth_context_ref,
            baseline_request_ref=self.baseline_request_ref,
            content_type=self.identity_media_type,
        )
        if self.id and self.id != stable_id:
            legacy_id = attack_surface_input_fingerprint(
                objective_id=self.objective_id, target_origin=self.target_origin,
                method=self.method, endpoint=self.endpoint, parameter=self.parameter,
                location=self.location, input_type=self.input_type,
            )
            bound_legacy_id = attack_surface_input_fingerprint(
                objective_id=self.objective_id, target_origin=self.target_origin,
                method=self.method, endpoint=self.endpoint, parameter=self.parameter,
                location=self.location, input_type=self.input_type,
                auth_context_ref=self.auth_context_ref, baseline_request_ref=self.baseline_request_ref,
            )
            if self.id not in {legacy_id, bound_legacy_id}:
                raise ValueError("input id does not match its semantic fingerprint")
            self.identity_media_type = ""
            return
        self.id = stable_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "objective_id": self.objective_id,
            "target_origin": self.target_origin,
            "method": self.method,
            "endpoint": self.endpoint,
            "parameter": self.parameter,
            "location": self.location,
            "input_type": self.input_type,
            "content_type": self.content_type,
            "identity_media_type": self.identity_media_type,
            "sample_payload": self.sample_payload,
            "baseline_request_ref": self.baseline_request_ref,
            "auth_context_ref": self.auth_context_ref,
            "source_ref": self.source_ref,
            "disposition": self.disposition,
            "candidate_ids": list(self.candidate_ids),
            "disposition_reason": self.disposition_reason,
            "disposition_transitions": list(self.disposition_transitions),
        }

    @classmethod
    def from_dict(cls, value: Any) -> AttackSurfaceInput | None:
        if not isinstance(value, dict):
            return None
        try:
            objective_id = value.get("objective_id")
            target_origin = value.get("target_origin")
            if not isinstance(objective_id, str) or not isinstance(target_origin, str):
                return None
            return cls(
                id=value.get("id", "") if isinstance(value.get("id", ""), str) else "",
                objective_id=objective_id,
                target_origin=target_origin,
                method=value.get("method"),
                endpoint=value.get("endpoint"),
                parameter=value.get("parameter"),
                location=value.get("location"),
                input_type=value.get("input_type"),
                content_type=value.get("content_type"),
                identity_media_type=value.get("identity_media_type", ""),
                sample_payload=value.get("sample_payload"),
                baseline_request_ref=value.get("baseline_request_ref"),
                auth_context_ref=value.get("auth_context_ref"),
                source_ref=value.get("source_ref"),
                disposition=value.get("disposition", "pending"),
                candidate_ids=value.get("candidate_ids", []),
                disposition_reason=value.get("disposition_reason"),
                disposition_transitions=value.get("disposition_transitions", []),
            )
        except (TypeError, ValueError):
            return None


@dataclass(slots=True)
class PhaseCoverage:
    status: PhaseCoverageStatus
    reason: str | None = None
    # Chỉ nguồn gốc được tin cậy mới ghi nhận nội dung mới; lời mô tả hay mã Observation chưa đủ.
    # Danh sách dấu vân tay có giới hạn và không loại bản cũ để nhường chỗ.
    source_fingerprints: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.status not in PHASE_COVERAGE_STATUSES:
            raise ValueError(f"unknown phase coverage status: {self.status}")
        self.reason = _text(self.reason, limit=300)
        if self.status != "performed" and not self.reason:
            raise ValueError(f"{self.status} phase coverage requires a reason")
        self.source_fingerprints = tuple(dict.fromkeys(
            value for value in self.source_fingerprints
            if isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value)))[:128]

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {"status": self.status, "reason": self.reason}
        if self.source_fingerprints:
            value['source_fingerprints'] = list(self.source_fingerprints)
        return value

    @classmethod
    def from_dict(cls, value: Any) -> PhaseCoverage | None:
        if not isinstance(value, dict):
            return None
        status = value.get("status")
        if not isinstance(status, str) or status not in PHASE_COVERAGE_STATUSES:
            return None
        try:
            sources = value.get('source_fingerprints', [])
            return cls(status, value.get("reason"), tuple(sources) if isinstance(sources, list) else ())  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None


@dataclass(slots=True)
class WorkflowPhaseCompletion:
    objective_id: str
    phase: WorkflowPhase
    target_origin: str
    artifact_ref: str
    no_inputs_discovered: bool = False
    coverage: dict[str, PhaseCoverage] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.objective_id = _text(self.objective_id, limit=80) or ""
        if not self.objective_id:
            raise ValueError("objective_id is required")
        if self.phase not in WORKFLOW_PHASES:
            raise ValueError(f"unknown workflow phase: {self.phase}")
        self.target_origin = normalize_target_origin(self.target_origin) or ""
        self.artifact_ref = _text(self.artifact_ref, limit=500) or ""
        if not self.target_origin or not self.artifact_ref:
            raise ValueError("phase completion requires target_origin and artifact_ref")
        if not isinstance(self.no_inputs_discovered, bool):
            raise ValueError("no_inputs_discovered must be a boolean")
        if self.no_inputs_discovered and self.phase != "input_analysis":
            raise ValueError(
                "no_inputs_discovered is only valid for input analysis completion"
            )
        expected = set(PHASE_COVERAGE_DIMENSIONS.get(self.phase, ()))
        actual = set(self.coverage)
        if expected and actual != expected:
            missing = sorted(expected - actual)
            extra = sorted(actual - expected)
            raise ValueError(
                f"{self.phase} completion requires coverage for all dimensions "
                f"(missing={missing}, extra={extra})"
            )
        if not expected and actual:
            raise ValueError(f"{self.phase} does not accept discovery coverage")
        if any(not isinstance(item, PhaseCoverage) for item in self.coverage.values()):
            raise ValueError("phase coverage values must be PhaseCoverage records")
        if any(item.status in {"failed", "cancelled"} for item in self.coverage.values()):
            raise ValueError("phase completion cannot contain failed or cancelled coverage")

    @property
    def key(self) -> str:
        return f"{self.objective_id}:{self.phase}"

    def to_dict(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "objective_id": self.objective_id,
            "phase": self.phase,
            "target_origin": self.target_origin,
            "artifact_ref": self.artifact_ref,
        }
        if self.no_inputs_discovered:
            value["no_inputs_discovered"] = True
        if self.coverage:
            value["coverage"] = {
                key: item.to_dict() for key, item in sorted(self.coverage.items())
            }
        return value

    @classmethod
    def from_dict(
        cls,
        value: Any,
        *,
        allow_legacy_coverage: bool = False,
    ) -> WorkflowPhaseCompletion | None:
        if not isinstance(value, dict):
            return None
        try:
            objective_id = value.get("objective_id")
            phase = value.get("phase")
            target_origin = value.get("target_origin")
            artifact_ref = value.get("artifact_ref")
            if (
                not isinstance(objective_id, str)
                or not isinstance(phase, str)
                or not isinstance(target_origin, str)
                or not isinstance(artifact_ref, str)
            ):
                return None
            no_inputs_discovered = value.get("no_inputs_discovered", False)
            raw_coverage = value.get("coverage")
            coverage: dict[str, PhaseCoverage] = {}
            if "coverage" in value:
                if not isinstance(raw_coverage, dict):
                    return None
                for dimension, raw_record in raw_coverage.items():
                    record = PhaseCoverage.from_dict(raw_record)
                    if not isinstance(dimension, str) or record is None:
                        return None
                    coverage[dimension] = record
            elif (
                allow_legacy_coverage
                and phase in PHASE_COVERAGE_DIMENSIONS
            ):
                # Chỉ trạng thái lưu trước phiên bản 4 mới chưa có báo cáo Coverage.
                coverage = {
                    dimension: PhaseCoverage(
                        "skipped", "legacy phase completion predates coverage reporting"
                    )
                    for dimension in PHASE_COVERAGE_DIMENSIONS[phase]
                }
            return cls(
                objective_id,
                cast(WorkflowPhase, phase),
                target_origin,
                artifact_ref,
                no_inputs_discovered,
                coverage,
            )
        except (TypeError, ValueError):
            return None


# ===== KẾT QUẢ XÁC MINH VÀ DỌN DẸP =====
# Lưu kết quả đánh giá gắn với Candidate, lượt xác minh và bằng chứng
@dataclass(slots=True)
class ValidationResult:
    candidate_id: str
    skill_name: str
    outcome: ValidationOutcome
    evidence_refs: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    repeatable: bool | None = None
    confirmation: dict[str, Any] | None = None
    mutation_performed: bool | None = False
    cleanup_status: str | None = None
    deferred_reason: str | None = None
    notes: str | None = None
    coverage_synced: bool | None = None
    recorded_at: str | None = None
    session_id: str | None = None
    cleanup_state: CleanupState | None = None
    objective_id: str | None = None
    assessment_source: str | None = None
    assessment_contract_version: int = 1
    result_id: str | None = None
    attempt_id: str | None = None
    candidate_binding: str | None = None
    evidence_manifest: list[dict[str, Any]] = field(default_factory=list)
    assessment: dict[str, Any] = field(default_factory=dict)
    assessment_binding: str | None = None
    supersedes: str | None = None

    def __post_init__(self) -> None:
        self.candidate_id = _text(self.candidate_id, limit=80) or ""
        self.skill_name = normalize_metadata_name(self.skill_name)
        if not self.candidate_id or not self.skill_name:
            raise ValueError("candidate_id and skill_name are required")
        if not is_validation_outcome(self.outcome):
            raise ValueError(f"unknown validation outcome: {self.outcome}")
        if (not isinstance(self.assessment_contract_version, int) or isinstance(self.assessment_contract_version, bool)
                or self.assessment_contract_version not in {1, 2}):
            raise ValueError("unsupported assessment contract version")
        if self.assessment_source not in {None, "agent", "operator", "legacy-verifier"}:
            raise ValueError("invalid assessment source")
        if (not isinstance(self.evidence_manifest, list) or len(self.evidence_manifest) > 32
                or not isinstance(self.assessment, dict)
                or len(json.dumps(self.evidence_manifest)) > 2 * 1024 * 1024):
            raise ValueError("invalid bounded assessment manifest")
        self.evidence_refs = _strings(self.evidence_refs, maximum=_MAX_REFS)
        self.techniques = _strings(self.techniques, maximum=_MAX_TECHNIQUES)
        if self.repeatable is not None and not isinstance(self.repeatable, bool):
            raise ValueError("repeatable must be a boolean or null")
        if self.confirmation is not None:
            if not isinstance(self.confirmation, dict):
                raise ValueError("confirmation must be an object or null")
            encoded = json.dumps(self.confirmation, ensure_ascii=False, default=str)
            if len(encoded) > 6000:
                raise ValueError("confirmation exceeds the structured evidence limit")
            sanitized = redact_payload(self.confirmation)
            if not isinstance(sanitized, dict):
                raise ValueError("confirmation must remain an object after redaction")
            self.confirmation = sanitized
        if self.mutation_performed is not None and not isinstance(self.mutation_performed, bool):
            raise ValueError("mutation_performed must be a boolean or null (unknown)")
        self.cleanup_status = _text(self.cleanup_status)
        if self.cleanup_state is None:
            self.cleanup_state = _infer_cleanup_state(
                self.mutation_performed, self.cleanup_status
            )
        elif not isinstance(self.cleanup_state, str) or self.cleanup_state not in CLEANUP_STATES:
            raise ValueError(f"unknown cleanup state: {self.cleanup_state}")
        if self.coverage_synced is not None and not isinstance(self.coverage_synced, bool):
            raise ValueError("coverage_synced must be a boolean or null")
        self.deferred_reason = _text(self.deferred_reason)
        self.notes = _text(self.notes, limit=_MAX_NOTES_LENGTH)
        self.recorded_at = _text(self.recorded_at, limit=80)
        self.session_id = _text(self.session_id, limit=120)
        self.objective_id = _text(self.objective_id, limit=80)

    def validate_cleanup_submission(self) -> None:
        # Kiểm tra tính nhất quán của khai báo dọn dẹp mới; không sửa lịch sử đã lưu.
        # Ghi nhận có thay đổi cả khi máy chủ báo nhận thao tác ghi, chưa cần chứng minh dữ liệu tồn tại.
        # Trạng thái dọn dẹp không cấp quyền thực hiện và không xác nhận nội dung cơ sở dữ liệu.
        detail = (self.cleanup_status or "").casefold()
        if self.mutation_performed is None:
            if self.cleanup_state not in {"unknown", "not-attempted", "pending", "failed", "requires-user-action"}:
                raise ValueError("unknown mutation cannot establish cleanup succeeded/not-required")
            return
        if not self.mutation_performed:
            detail = _without_negated_state_changes(detail)
            if self.cleanup_state != "not-required":
                raise ValueError("cleanup declaration contradicts mutation_performed=false")
            for clause in re.split(r"[.;!?]|\b(?:but|however)\b", detail):
                inferred, parent_reset_only, awaiting = _cleanup_submission_signals(clause)
                if (inferred in {"succeeded", "failed", "requires-user-action"}
                        and not parent_reset_only and (inferred == "succeeded" or not awaiting)):
                    raise ValueError("cleanup declaration contradicts mutation_performed=false")
            return
        inferred, parent_reset_only, awaiting = _cleanup_submission_signals(detail)
        if self.cleanup_state == "not-required":
            # Chỉ nói không thực hiện hoặc không cần dọn dẹp chưa phải lý do giải thích.
            reason = re.sub(
                r"\b(?:(?:cleanup\s+)?(?:was\s+)?)?(?:not required|not applicable|"
                r"not performed|not attempted|not done|no cleanup|n/a|none)\b", "", detail,
            ).strip(" \t\n:;,.()-")
            remaining_state = _infer_cleanup_state(True, reason)
            if (inferred != "not-required" or not reason
                    or remaining_state in {"failed", "requires-user-action"}
                    or re.search(r"\b(?:awaiting|waiting|verification pending|no cleanup capability)\b", detail)):
                raise ValueError("mutation cleanup not-required needs an explicit justification")
            return
        if self.cleanup_state == "succeeded":
            # Từ chối khai báo mâu thuẫn; không buộc giải thích dọn dẹp hợp lệ dùng một tập động từ cố định.
            if (not detail or awaiting or parent_reset_only
                    or inferred in {"failed", "requires-user-action", "not-required"}):
                raise ValueError("cleanup succeeded requires performed Agent cleanup, not pending work or parent reset")
        elif inferred in {"succeeded", "not-required"} and not awaiting:
            raise ValueError("unresolved cleanup state contradicts completed/not-required cleanup status")

    def to_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "skill_name": self.skill_name,
            "outcome": self.outcome,
            "evidence_refs": list(self.evidence_refs),
            "techniques": list(self.techniques),
            "repeatable": self.repeatable,
            "confirmation": self.confirmation,
            "mutation_performed": self.mutation_performed,
            "cleanup_status": self.cleanup_status,
            "cleanup_state": self.cleanup_state,
            "deferred_reason": self.deferred_reason,
            "notes": self.notes,
            "coverage_synced": self.coverage_synced,
            "recorded_at": self.recorded_at,
            "session_id": self.session_id,
            "objective_id": self.objective_id,
            **({key: getattr(self, key) for key in (
                "assessment_source", "assessment_contract_version", "result_id", "attempt_id",
                "candidate_binding", "evidence_manifest", "assessment", "assessment_binding", "supersedes",
            )} if self.assessment_contract_version >= 2 else {}),
        }

    def public_dict(self) -> dict[str, Any]:
        # Trả các tham chiếu Evidence gọn; lưu lượng gốc vẫn nằm trong kho có giới hạn.
        row = self.to_dict()
        if self.assessment_contract_version >= 2:
            row["evidence_manifest"] = [
                {"hash": entry["hash"], "source": {key: value for key, value in entry["source"].items()
                 if key in {"id", "source_kind", "producer", "role", "required", "method", "url", "status", "complete",
                            "truncated", "execution_status", "elapsed_ms", "attempt_id", "response_cap", "source_details"}}}
                for entry in self.evidence_manifest]
        return row

    @classmethod
    def from_dict(cls, value: Any) -> ValidationResult | None:
        if not isinstance(value, dict):
            return None
        try:
            candidate_id = value.get("candidate_id")
            skill_name = value.get("skill_name")
            outcome = value.get("outcome")
            if (
                not isinstance(candidate_id, str)
                or not isinstance(skill_name, str)
                or not isinstance(outcome, str)
            ):
                return None
            return cls(
                candidate_id=candidate_id,
                skill_name=skill_name,
                outcome=outcome,  # type: ignore[arg-type]
                evidence_refs=value.get("evidence_refs", []),
                techniques=value.get("techniques", []),
                repeatable=value.get("repeatable"),
                confirmation=value.get("confirmation"),
                mutation_performed=value.get("mutation_performed", False),
                cleanup_status=value.get("cleanup_status"),
                cleanup_state=value.get("cleanup_state"),
                deferred_reason=value.get("deferred_reason"),
                notes=value.get("notes"),
                coverage_synced=value.get("coverage_synced"),
                recorded_at=value.get("recorded_at"),
                session_id=value.get("session_id"),
                objective_id=value.get("objective_id"),
                **{key: value[key] for key in (
                    "assessment_source", "assessment_contract_version", "result_id", "attempt_id",
                    "candidate_binding", "evidence_manifest", "assessment", "assessment_binding", "supersedes",
                ) if key in value},
            )
        except (TypeError, ValueError):
            return None


def validation_result_fingerprint(result: ValidationResult) -> str:
    semantic_identity = {
        "candidate_id": result.candidate_id,
        "skill_name": result.skill_name,
        "outcome": result.outcome,
        "evidence_refs": sorted(result.evidence_refs),
        "techniques": sorted(result.techniques),
        "repeatable": result.repeatable,
        "confirmation": result.confirmation,
        "mutation_performed": result.mutation_performed,
    }
    if result.assessment_contract_version >= 2:
        semantic_identity["assessment_binding"] = result.assessment_binding
        semantic_identity["result_id"] = result.result_id
    body = json.dumps(semantic_identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _cleanup_submission_signals(detail: str) -> tuple[CleanupState, bool, bool]:
    parent_reset_only = bool(re.search(
        r"\b(?:parent(?: benchmark)?|benchmark|external) reset\b", detail,
    )) and not re.search(r"\bagent cleanup\s+(?:deleted|removed|rolled back|performed|verified|succeeded)\b", detail)
    awaiting = bool(re.search(
        r"\b(?:pending|awaiting|waiting|unverified|not verified|not yet requested|"
        r"not performed|not attempted|not done|no cleanup|not cleaned|not deleted|"
        r"not removed|not restored|not rolled back)\b", detail,
    ))
    return _infer_cleanup_state(True, detail), parent_reset_only, awaiting


def _without_negated_state_changes(detail: str) -> str:
    # Nhận diện lời khẳng định không thay đổi trạng thái trong kết quả mới.
    # Chỉ loại cụm hành động bị phủ định; giữ các mệnh đề về thất bại, chờ dọn dẹp hoặc đặt lại.
    # Quá trình khôi phục vẫn giữ cách diễn giải lịch sử.
    action = r"(?:created|modified|cleaned|deleted|removed|restored|rolled back|performed|attempted|done)\b"
    actions = rf"{action}(?:\s*(?:,\s*(?:or\s+)?|or\s+){action})*"
    return re.sub(
        r"\b(?:no\s+(?:(?:server[- ]side|persistent)\s+)?(?:state|resources?|records?|data)\s+"
        r"(?:was|were|has been|have been)\s+|no\s+cleanup\s+(?:(?:was|has been)\s+)?|not\s+)"
        + actions, "", detail,
    )


def _infer_cleanup_state(
    mutation_performed: bool | None, cleanup_status: str | None,
) -> CleanupState:
    if mutation_performed is None:
        return "unknown"
    if not mutation_performed:
        return "not-required"
    detail = (cleanup_status or "").casefold()
    if not detail:
        return "pending"
    if any(term in detail for term in ("not applicable", "not required")):
        return "not-required"
    if any(term in detail for term in (
        "401", "403", "permission denied", "authorization required",
        "requires user", "operator action", "manual action",
    )):
        return "requires-user-action"
    if any(term in detail for term in ("failed", "failure", "error", "denied", "timeout")):
        return "failed"
    if any(term in detail for term in (
        "not cleaned", "not deleted", "not removed", "not restored", "not rolled back",
    )):
        return "pending"
    if any(term in detail for term in (
        "cleaned", "deleted", "removed", "rolled back", "restored", "success",
    )):
        return "succeeded"
    return "pending"


def _merge_compatible_context(
    existing: Any,
    incoming: Any,
    fields: tuple[str, ...],
    *,
    anchors: tuple[str, ...],
) -> bool:
    # Bổ sung ngữ cảnh yêu cầu còn thiếu chỉ khi các thông tin đã biết không mâu thuẫn.
    if any(
        getattr(existing, field_name) is not None
        and getattr(incoming, field_name) is not None
        and (normalize_media_type(getattr(existing, field_name)) != normalize_media_type(getattr(incoming, field_name))
             if field_name == "content_type" else getattr(existing, field_name) != getattr(incoming, field_name))
        for field_name in fields
    ):
        return False
    existing_has_context = any(
        getattr(existing, field_name) is not None for field_name in fields
    )
    incoming_has_context = any(
        getattr(incoming, field_name) is not None for field_name in fields
    )
    fills_context = any(getattr(existing, name) is None and getattr(incoming, name) is not None for name in fields)
    if fills_context and existing_has_context and incoming_has_context and not any(
        getattr(existing, field_name) is not None
        and getattr(existing, field_name) == getattr(incoming, field_name)
        for field_name in anchors
    ):
        return False
    for field_name in fields:
        if getattr(existing, field_name) is None:
            setattr(existing, field_name, getattr(incoming, field_name))
    return True


# ===== TRẠNG THÁI WORKFLOW CỦA PHIÊN =====
# Quản lý mục tiêu, tiến độ, đầu vào, Candidate, kết quả kiểm tra và tham chiếu bằng chứng
@dataclass(slots=True)
class WorkflowState:
    # Định danh chỉ có trong Runtime; phiên khôi phục cùng dữ liệu vẫn là chủ sở hữu mới.
    generation: str = field(default_factory=lambda: uuid.uuid4().hex, init=False, repr=False, compare=False)
    retired: asyncio.Event = field(default_factory=asyncio.Event, init=False, repr=False, compare=False)
    lifecycle_lock: Any = field(default_factory=threading.RLock, init=False, repr=False, compare=False)
    version: int = 8
    objective: WorkflowObjective | None = None
    candidates: dict[str, Candidate] = field(default_factory=dict)
    validation_results: list[ValidationResult] = field(default_factory=list)
    evidence: dict[str, EvidenceArtifact] = field(default_factory=dict)
    attack_surface_inputs: dict[str, AttackSurfaceInput] = field(default_factory=dict)
    endpoints: dict[str, EndpointRecord] = field(default_factory=dict)
    discovery_sources: dict[str, SourceRecord] = field(default_factory=dict)
    discovery_provenance: dict[str, ProvenanceRecord] = field(default_factory=dict)
    discovery_restore_invalid: bool = False
    phase_completions: dict[str, WorkflowPhaseCompletion] = field(default_factory=dict)
    phase_coverage: dict[str, dict[str, PhaseCoverage]] = field(default_factory=dict)
    active_candidate_ids: set[str] = field(default_factory=set)
    completed_skills: set[str] = field(default_factory=set)
    completed_artifacts: dict[str, str] = field(default_factory=dict)
    persisted_findings: dict[str, str] = field(default_factory=dict)
    current_phase: str | None = None
    scanner_jobs: dict[str, dict[str, Any]] = field(default_factory=dict)
    scanner_observations: dict[str, str] = field(default_factory=dict)
    # Lưu các lượt xác minh của Candidate theo mã lượt xác minh
    attempts: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Theo dõi sửa hồ sơ Evidence riêng với khai báo bất biến của từng lượt xác minh.
    evidence_recovery: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Quyết định của phiên gắn với phiên bản kết quả; không cấp quyền thực thi.
    retry_decisions: dict[str, dict[str, Any]] = field(default_factory=dict)
    selected_sources: dict[str, dict[str, Any]] = field(default_factory=dict)
    evidence_sources: dict[str, list[str]] = field(default_factory=dict)
    mutation_lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False, compare=False)
    # Theo dõi mốc lưu chỉ trong Runtime; không tuần tự hóa hoặc dùng làm căn cứ cấp quyền.
    committed_revision: int = field(default=0, repr=False, compare=False)

    def mark_committed(self) -> None:
        # Đánh dấu thay đổi trạng thái chuẩn để có thể lưu trước điểm chờ bất đồng bộ kế tiếp.
        self.committed_revision += 1

    @staticmethod
    def normalize_retry_decision(value: Any) -> dict[str, str]:
        if (not isinstance(value, dict) or set(value) != {"decision", "reason"}
                or not isinstance(value.get("decision"), str)
                or value.get("decision") not in {"retry", "decline"}):
            raise ValueError("retry_decision requires decision=retry|decline and an evidence-grounded reason")
        reason = _text(value.get("reason"), limit=_MAX_NOTES_LENGTH)
        if not reason:
            raise ValueError("retry_decision requires an evidence-grounded reason; retry describes the revised strategy")
        return {"decision": value["decision"], "reason": reason}

    def retry_decision(self, candidate_id: str) -> dict[str, str] | None:
        from .assessment import candidate_binding
        candidate = self.candidates.get(candidate_id)
        result = self.latest_result(candidate_id)
        row = self.retry_decisions.get(candidate_id)
        if (not candidate or candidate.status == "validating"
                or not result or result.outcome != "insufficient-evidence" or not row
                or row.get("objective_id") != (self.objective.id if self.objective else None)
                or row.get("candidate_binding") != candidate_binding(candidate)
                or row.get("result_fingerprint") != validation_result_fingerprint(result)):
            return None
        return self.normalize_retry_decision({key: row.get(key) for key in ("decision", "reason")})

    def record_retry_decision(self, candidate_id: str, value: Any) -> dict[str, str]:
        from .assessment import candidate_binding
        decision = self.normalize_retry_decision(value)
        candidate = self.candidates[candidate_id]
        result = self.latest_result(candidate_id)
        if result is None or result.outcome != "insufficient-evidence" or candidate.status == "validating":
            raise ValueError("retry decision requires a closed insufficient-evidence result")
        self.retry_decisions[candidate_id] = {
            **decision, "objective_id": self.objective.id if self.objective else None,
            "candidate_binding": candidate_binding(candidate),
            "result_fingerprint": validation_result_fingerprint(result),
        }
        self.mark_committed()
        return decision

    def objective_sources(self) -> tuple[SourceRecord, ...]:
        objective = self.objective
        return tuple(row for row in self.discovery_sources.values() if objective is not None
                     and row.objective_id == objective.id and row.target_origin == objective.target_origin)

    def objective_endpoints(self) -> tuple[EndpointRecord, ...]:
        objective = self.objective
        return tuple(row for row in self.endpoints.values() if objective is not None
                     and row.objective_id == objective.id and row.target_origin == objective.target_origin)

    def discovery_source(self, source_id: str, *, generation: str,
                         retained_ref: str | None = None) -> SourceRecord:
        if generation != self.generation:
            raise ValueError('discovery source generation changed; inspect current source IDs')
        row = self.discovery_sources.get(source_id)
        if row is None:
            raise ValueError('unknown discovery source; use the exact published ID, never guess a replacement')
        objective = self.objective
        if (objective is None or objective.mode != 'whole_target' or row.objective_id != objective.id
                or row.target_origin != objective.target_origin):
            raise ValueError('discovery source is outside the active objective/origin')
        if retained_ref is not None and retained_ref != row.retained_ref:
            raise ValueError('discovery source retained reference mismatch')
        return row

    def update_discovery_source(self, source_id: str, *, generation: str,
                                retained_ref: str | None = None, **changes: Any) -> SourceRecord:
        from dataclasses import replace
        row = self.discovery_source(source_id, generation=generation, retained_ref=retained_ref)
        if set(changes) - {'selected', 'disposition', 'limitations', 'stop_reason', 'bounded_stop',
                           'processing_bounds', 'content_identity'}:
            raise ValueError('discovery provenance is immutable; re-read the exact admitted source')
        if row.selected and changes.get('selected') is False:
            raise ValueError('selected source must be explicitly dispositioned, never silently removed')
        if 'limitations' in changes:
            from .discovery.inventory import notes
            changes['limitations'] = notes(tuple(dict.fromkeys((*row.limitations, *notes(changes['limitations'])))))
        updated = replace(row, **changes)
        if updated == row:
            return row
        self.discovery_sources[row.id] = updated
        self._invalidate_inventory_reviews(None)
        self.mark_committed()
        return updated

    def source_completion_error(self) -> str | None:
        if self.discovery_restore_invalid:
            return 'discovery metadata restore failed; restore a valid snapshot or reset the objective before completion'
        row = next((row for row in self.objective_sources() if row.unresolved), None)
        return f'selected source {row.id} remains {row.disposition}' if row is not None else None

    def admit_discovery(self, source: SourceRecord, endpoints: tuple[EndpointRecord, ...] = (),
                        provenance: tuple[ProvenanceRecord, ...] = ()) -> SourceRecord:
        # Tiếp nhận dữ liệu khám phá và kiểm tra liên kết nguyên tử trong khóa của bên gọi.
        # Bên tạo dữ liệu phải kiểm tra kho gốc và chủ sở hữu trước; liên kết hợp lệ không cấp quyền đọc.
        from .discovery.inventory import MAX_ENDPOINTS, MAX_SOURCES, MAX_PROVENANCE, MAX_SOURCE_RECORDS
        objective = self.objective
        if (objective is None or objective.mode != 'whole_target'
                or source.objective_id != objective.id or source.target_origin != objective.target_origin):
            raise ValueError('discovery source must belong to the active whole-target objective/origin')
        if SourceRecord(**source.to_dict()) != source:
            raise ValueError('invalid source metadata')
        proposed_endpoints = dict(self.endpoints)
        proposed_provenance = dict(self.discovery_provenance)
        for row in endpoints:
            if (EndpointRecord(**row.to_dict()) != row or row.objective_id != objective.id
                    or row.target_origin != objective.target_origin):
                raise ValueError('endpoint belongs to another objective/origin')
            proposed_endpoints[row.id] = row
        for row in provenance:
            endpoint = proposed_endpoints.get(row.endpoint_id)
            if (ProvenanceRecord(**row.to_dict()) != row or row.source_id != source.id or endpoint is None
                    or endpoint.objective_id != source.objective_id or endpoint.target_origin != source.target_origin):
                raise ValueError('provenance source/endpoint ownership mismatch; use exact published IDs')
            if row.input_id is not None:
                item = self.attack_surface_inputs.get(row.input_id)
                if (item is None or item.objective_id != source.objective_id
                        or item.target_origin != source.target_origin
                        or canonical_endpoint(item.endpoint, item.target_origin) != endpoint.url
                        or item.method != endpoint.method
                        or (row.media_type is not None and item.content_type is not None
                            and normalize_media_type(row.media_type) != normalize_media_type(item.content_type))):
                    raise ValueError('provenance input operation mismatch; no context borrowing')
            proposed_provenance[row.id] = row
        if source.kind in {'ffuf', 'nmap'} or source.scanner_job_id is not None:
            raise ValueError('unavailable: external scanner source admission has been removed')
        if (len(proposed_endpoints) > MAX_ENDPOINTS or len(proposed_provenance) > MAX_PROVENANCE
                or len(set(self.discovery_sources) | {source.id}) > MAX_SOURCES
                or sum(row.source_id == source.id for row in proposed_provenance.values()) > MAX_SOURCE_RECORDS):
            raise ValueError('discovery metadata bound reached; record an explicit bounded stop')
        stored = self.discovery_sources.get(source.id, source)
        if (proposed_endpoints == self.endpoints and proposed_provenance == self.discovery_provenance
                and source.id in self.discovery_sources):
            return stored
        self.endpoints = proposed_endpoints
        self.discovery_provenance = proposed_provenance
        self.discovery_sources[source.id] = stored
        # So sánh trước đó đã xác nhận danh mục thay đổi; không cần tuần tự hóa toàn bộ đồ thị lần nữa.
        self._invalidate_inventory_reviews(None)
        self.mark_committed()
        return stored

    @staticmethod
    def _media_enrichment_match(existing: Any, incoming: Any, *, candidate: bool) -> bool:
        fields = ("objective_id", "method", "endpoint", "parameter", "location",
                  "baseline_request_ref", "auth_context_ref")
        fields += ("target", "candidate_class", "test_case") if candidate else ("target_origin", "input_type")
        return (
            all(getattr(existing, name) == getattr(incoming, name) for name in fields)
            and not existing.identity_media_type
            and bool(incoming.identity_media_type)
            and normalize_media_type(existing.content_type) in (None, incoming.identity_media_type)
            and any(getattr(existing, name) is not None and getattr(existing, name) == getattr(incoming, name)
                    for name in ("baseline_request_ref", "source_ref", "request_template" if candidate else "sample_payload"))
        )

    # Thêm hoặc bổ sung Candidate tương thích, giữ định danh và các liên kết đã có.
    def add_candidate(self, candidate: Candidate, *, input_id: str | None = None) -> tuple[Candidate, bool]:
        # Đăng ký hoặc bổ sung Candidate không được tự nhận đã bắt đầu thực thi.
        # Chỉ start_validation tạo lượt xác minh; khôi phục lịch sử đi qua đường riêng.
        if candidate.status == "validating":
            raise ValueError(
                "validating is runtime-owned; record_candidate must omit status or use queued, "
                "then call start_validation with the returned candidate_id"
            )
        # Kiểm tra Input liên kết và tìm Candidate đã tồn tại, kể cả trường hợp bổ sung loại nội dung.
        if input_id is not None:
            self.validate_input_candidate(input_id, candidate)
        existing = self.candidates.get(candidate.id)
        if existing is None:
            existing = next((row for row in self.candidates.values()
                             if self._media_enrichment_match(row, candidate, candidate=True)), None)
        if existing is not None:
            # Kiểm tra bản gộp dự kiến với mọi liên kết trước khi thay đổi dữ liệu Candidate.
            prospective = deepcopy(existing)
            for name in ("content_type", "request_template", "baseline_request_ref", "auth_context_ref", "source_ref"):
                if getattr(prospective, name) is None:
                    setattr(prospective, name, getattr(candidate, name))
            if input_id is not None:
                self.validate_input_candidate(input_id, prospective)
            for item in self.attack_surface_inputs.values():
                if existing.id in item.candidate_ids:
                    self.validate_input_candidate(item.id, prospective)
            if existing.status == "validating":
                from .assessment import candidate_binding
                binding = candidate_binding(prospective)
                if any(attempt.get("status") == "active"
                       and attempt.get("candidate_id") == existing.id
                       and attempt.get("candidate_binding") != binding
                       for attempt in self.attempts.values()):
                    raise ValueError(
                        "active validation request context cannot change during candidate enrichment; "
                        "continue the current attempt or record its honest unresolved result, "
                        "then update context and call start_validation for a new attempt"
                    )
            # Chỉ nhận ngữ cảnh không mâu thuẫn rồi gộp tín hiệu và thông tin còn thiếu.
            merged = _merge_compatible_context(
                existing,
                candidate,
                (
                    "content_type",
                    "request_template",
                    "baseline_request_ref",
                    "auth_context_ref",
                    "source_ref",
                ),
                anchors=("baseline_request_ref", "auth_context_ref", "source_ref"),
            )
            if not merged:
                raise ValueError("candidate request context conflicts with existing candidate")
            existing.signals = list(dict.fromkeys([*existing.signals, *candidate.signals]))[
                :_MAX_SIGNALS
            ]
            for field_name in (
                "source_skill",
                "priority",
            ):
                if getattr(existing, field_name) is None:
                    setattr(existing, field_name, getattr(candidate, field_name))
            return existing, False

        # Với Candidate mới, đăng ký bản ghi và đưa trạng thái đang mở vào tập theo dõi.
        self.candidates[candidate.id] = candidate
        if candidate.status in {"new", "queued", "validating"}:
            self.active_candidate_ids.add(candidate.id)
        return candidate, True

    def objective_candidates(self) -> tuple[Candidate, ...]:
        objective = self.objective
        if objective is None or objective.mode != "whole_target":
            return ()
        return tuple(
            candidate
            for candidate in sorted(self.candidates.values(), key=lambda item: item.id)
            if candidate.objective_id == objective.id
            and candidate_origin(candidate.target) == objective.target_origin
        )

    @staticmethod
    def candidate_belongs_to_objective(
        candidate: Candidate, objective: WorkflowObjective,
    ) -> bool:
        if objective.mode == "candidate_validation":
            return candidate.id == objective.candidate_id
        if candidate.objective_id != objective.id:
            return False
        if objective.target_origin is None:
            return True
        return candidate_origin(candidate.target) == objective.target_origin

    def link_requested_goal_candidate(
        self, goal_id: str, candidate_id: str,
    ) -> RequestedGoal:
        objective = self.objective
        if objective is None:
            raise ValueError("requested goal linkage requires an active objective")
        goal = next((item for item in objective.requested_goals if item.id == goal_id), None)
        candidate = self.candidates.get(candidate_id)
        if goal is None or candidate is None:
            raise ValueError("requested goal or candidate does not exist")
        if candidate.candidate_class != goal.candidate_class:
            raise ValueError("candidate class does not match requested goal")
        if not self.candidate_belongs_to_objective(candidate, objective):
            raise ValueError("candidate does not belong to the active objective")
        if candidate_id not in goal.candidate_ids:
            goal.candidate_ids.append(candidate_id)
            if goal.status in {
                "tested_confirmed", "tested_not_confirmed", "no_candidate", "blocked", "deferred",
            }:
                goal.status = "in_progress"
                goal.reason = "A new matching objective-scoped candidate requires validation."
            if goal.status != "no_candidate":
                goal.review_artifact_ref = None
                goal.review_binding = None
        if goal.status == "no_candidate":
            # Sửa trạng thái rà soát cũ còn sót sau khi Candidate phù hợp đã được liên kết.
            goal.status = "pending"
            goal.reason = "A matching objective-scoped candidate was added after review."
            goal.review_artifact_ref = None
            goal.review_binding = None
        return goal

    def objective_goal_candidates(self, goal: RequestedGoal) -> tuple[Candidate, ...]:
        objective = self.objective
        if objective is None:
            return ()
        return tuple(
            self.candidates[candidate_id]
            for candidate_id in goal.candidate_ids
            if candidate_id in self.candidates
            and self.candidates[candidate_id].candidate_class == goal.candidate_class
            and self.candidate_belongs_to_objective(self.candidates[candidate_id], objective)
        )

    def input_inventory_review_error(self) -> str | None:
        objective = self.objective
        if objective is None or objective.mode != "whole_target":
            return "no-candidate review requires an active whole-target objective"
        if reason := self.source_completion_error():
            return reason
        marker = self.phase_completions.get(f"{objective.id}:input_analysis")
        if marker is None or marker.target_origin != objective.target_origin:
            return "input analysis has not completed for the active objective"
        if not marker.artifact_ref:
            return "input analysis completion has no review artifact"
        inputs = self.objective_inputs()
        if not inputs and not marker.no_inputs_discovered:
            return "no-input inventory lacks an explicit input-analysis attestation"
        for item in inputs:
            if item.disposition in {"pending", "blocked"}:
                return f"input {item.id} remains {item.disposition}"
            if item.disposition == "dropped" and not _dropped_input_reviewable(item):
                return f"input {item.id} was dropped without a reviewable reason"
        return None

    def no_candidate_review_prerequisite_error(self, goal: RequestedGoal) -> str | None:
        objective = self.objective
        if objective is None or objective.mode != "whole_target":
            return "no-candidate review requires an active whole-target objective"
        if goal not in objective.requested_goals:
            return "requested goal does not belong to the active objective"
        if goal.status == "cancelled":
            return "requested goal was cancelled; a new explicit objective is required"
        inventory_error = self.input_inventory_review_error()
        if inventory_error:
            return inventory_error
        if any(
            candidate.candidate_class == goal.candidate_class
            for candidate in self.objective_candidates()
        ):
            return "a matching candidate exists; validate or disposition that candidate"
        return None

    def no_candidate_review_binding(self, goal: RequestedGoal, artifact_digest: str) -> str:
        # Ràng buộc lượt rà soát không có Candidate với đúng nội dung và danh mục của mục tiêu.
        objective = self.objective
        if objective is None:
            raise ValueError("no-candidate review requires an active objective")
        marker = self.phase_completions.get(f"{objective.id}:input_analysis")
        body = {
            "objective_id": objective.id, "target_origin": objective.target_origin,
            "goal_id": goal.id, "artifact_digest": artifact_digest,
            "input_analysis": marker.to_dict() if marker is not None else None,
            "inputs": [item.to_dict() for item in self.objective_inputs()],
            "discovery_inventory": self._inventory_signature(),
        }
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def mark_goal_no_candidate(
        self, goal_id: str, *, artifact_ref: str, review_binding: str,
    ) -> RequestedGoal:
        objective = self.objective
        if objective is None:
            raise ValueError("no-candidate review requires an active objective")
        goal = next((item for item in objective.requested_goals if item.id == goal_id), None)
        if goal is None:
            raise ValueError("requested goal does not belong to the active objective")
        reason = self.no_candidate_review_prerequisite_error(goal)
        marker = self.phase_completions.get(f"{objective.id}:input_analysis")
        if reason:
            raise ValueError(reason)
        if marker is None or artifact_ref != marker.artifact_ref:
            raise ValueError("review artifact must match the active input-analysis completion")
        goal.status = "no_candidate"
        goal.reason = "No objective-scoped candidate was recorded; class-specific validation was not performed."
        goal.review_artifact_ref = artifact_ref
        goal.review_binding = review_binding
        self.mark_committed()
        return goal

    def set_requested_goal_status(
        self,
        goal: RequestedGoal,
        status: GoalStatus,
        *,
        reason: str | None = None,
    ) -> None:
        if status not in {
            "pending", "in_progress", "tested_confirmed", "tested_not_confirmed",
            "no_candidate", "blocked", "deferred", "unsupported", "cancelled",
        }:
            raise ValueError(f"unknown requested goal status: {status}")
        if status == "no_candidate":
            raise ValueError("no_candidate requires the explicit workflow review action")
        changed = (goal.status, goal.reason, goal.review_artifact_ref, goal.review_binding) != (
            status, reason, None, None,
        )
        goal.status = status
        goal.reason = reason
        goal.review_artifact_ref = None
        goal.review_binding = None
        if changed:
            self.mark_committed()

    def objective_inputs(self) -> tuple[AttackSurfaceInput, ...]:
        objective = self.objective
        if objective is None or objective.mode != "whole_target":
            return ()
        return tuple(
            item
            for item in sorted(self.attack_surface_inputs.values(), key=lambda entry: entry.id)
            if item.objective_id == objective.id
            and item.target_origin == objective.target_origin
        )

    def completed_phases(self, objective: WorkflowObjective | None = None) -> frozenset[str]:
        current = objective or self.objective
        if current is None:
            return frozenset()
        return frozenset(
            marker.phase
            for marker in self.phase_completions.values()
            if marker.objective_id == current.id
            and marker.target_origin == current.target_origin
        )

    def is_next_phase(self, phase: WorkflowPhase) -> bool:
        objective = self.objective
        if objective is None or objective.mode != "whole_target":
            return False
        completed = self.completed_phases(objective)
        return next(
            (candidate for candidate in REQUIRED_WHOLE_TARGET_PHASES if candidate not in completed),
            None,
        ) == phase

    def phase_coverage_record(
        self, phase: WorkflowPhase, dimension: str
    ) -> PhaseCoverage | None:
        objective = self.objective
        if objective is None:
            return None
        marker = self.phase_completions.get(f"{objective.id}:{phase}")
        if marker is not None:
            return marker.coverage.get(dimension)
        return self.phase_coverage.get(
            self._phase_coverage_key(objective.id, phase), {}
        ).get(dimension)

    def needs_phase_coverage(
        self, phase: WorkflowPhase, dimension: str
    ) -> bool:
        if not self.is_next_phase(phase):
            return False
        record = self.phase_coverage_record(phase, dimension)
        return record is None or record.status in {"failed", "cancelled"}

    @staticmethod
    def _phase_coverage_key(objective_id: str, phase: WorkflowPhase) -> str:
        return f"{objective_id}:{phase}"

    def record_phase_coverage(
        self,
        phase: WorkflowPhase,
        dimension: str,
        status: PhaseCoverageStatus,
        *,
        objective_id: str,
        target_origin: str,
        reason: str | None = None,
        source_fingerprint: str | None = None,
    ) -> bool:
        objective = self.objective
        marker = PhaseCoverage(status, reason)
        if (
            objective is None
            or objective.mode != "whole_target"
            or objective.id != objective_id
            or objective.target_origin != normalize_target_origin(target_origin)
        ):
            raise ValueError("phase coverage must match the active objective and target")
        if phase not in PHASE_COVERAGE_DIMENSIONS:
            raise ValueError(f"{phase} does not require discovery coverage records")
        if dimension not in PHASE_COVERAGE_DIMENSIONS[phase]:
            raise ValueError(f"unknown {phase} coverage dimension: {dimension}")
        key = self._phase_coverage_key(objective_id, phase)
        if key in self.phase_completions:
            raise ValueError("phase coverage cannot change after phase completion")
        records = self.phase_coverage.setdefault(key, {})
        existing = records.get(dimension)
        marker.source_fingerprints = tuple(dict.fromkeys((
            *(existing.source_fingerprints if existing else ()),
            *((source_fingerprint,) if source_fingerprint and re.fullmatch(r'[0-9a-f]{64}', source_fingerprint) else ()),
        )))[:128]
        if records.get(dimension) == marker:
            return False
        records[dimension] = marker
        return True

    def _inventory_signature(self) -> str:
        source_ids = {row.id for row in self.objective_sources()}
        return json.dumps({'inputs': [item.to_dict() for item in self.objective_inputs()],
                           'endpoints': [row.to_dict() for row in self.objective_endpoints()],
                           'sources': [row.to_dict() for row in self.objective_sources()],
                           'provenance': [row.to_dict() for row in self.discovery_provenance.values()
                                          if row.source_id in source_ids]}, sort_keys=True)

    def _invalidate_inventory_reviews(self, previous: str | None) -> None:
        if self.objective is None or (previous is not None and previous == self._inventory_signature()):
            return
        for goal in self.objective.requested_goals:
            if goal.status == "no_candidate":
                goal.status = "pending"
                goal.reason = "Objective input inventory changed; a new review is required."
                goal.review_artifact_ref = None
                goal.review_binding = None

    def add_attack_surface_input(
        self, item: AttackSurfaceInput
    ) -> tuple[AttackSurfaceInput, bool]:
        objective = self.objective
        if (
            objective is None
            or objective.mode != "whole_target"
            or item.objective_id != objective.id
            or item.target_origin != objective.target_origin
        ):
            raise ValueError("input must belong to the active whole-target objective")
        # Kiểm tra cả dữ liệu nội bộ hoặc đã khôi phục; không đổi định danh hay cho bản ghi lỗi thực thi.
        if AttackSurfaceInput.from_dict(item.to_dict()) != item:
            raise ValueError("input id does not match its semantic fingerprint")
        incoming = self._canonical_input(item)
        matches = []
        for row in self.objective_inputs():
            if any(getattr(row, name) != getattr(incoming, name) for name in (
                "method", "parameter", "location", "input_type", "auth_context_ref", "baseline_request_ref",
            )):
                continue
            # URL cùng origin đã chuẩn hóa vẫn giữ nguyên đường dẫn và truy vấn.
            # Bỏ qua URL khác trước khi áp dụng cơ chế tiếp nhận và che dữ liệu cũ.
            if (row.endpoint is not None and row.endpoint.startswith(row.target_origin + "/")
                    and row.endpoint != incoming.endpoint):
                continue
            try:
                if canonical_endpoint(row.endpoint, row.target_origin) != incoming.endpoint:
                    continue
                normalized = self._canonical_input(row)
            except ValueError:
                continue  # Bản ghi lịch sử không hợp lệ vẫn có thể đọc hoặc ngừng sử dụng.
            if (normalized.id == incoming.id
                    or self._media_enrichment_match(normalized, incoming, candidate=False)):
                matches.append(row)
        if len(matches) > 1:
            raise ValueError("ambiguous canonical input match; inspect exact historical IDs and retire invalid work, never guess a replacement")
        # Chỉ so lại danh mục nếu đã có kết luận không có Candidate.
        # Giai đoạn khám phá có thể chuẩn bị dữ liệu tách biệt; tránh tuần tự hóa các endpoint không liên quan.
        previous = (self._inventory_signature()
                    if any(goal.status == 'no_candidate' for goal in objective.requested_goals) else None)
        existing = matches[0] if matches else None
        occupied = self.attack_surface_inputs.get(item.id)
        if occupied is not None and occupied is not existing:
            raise ValueError("input id is occupied by an incompatible historical record; preserve its exact ID and context")
        prospective = deepcopy(existing or item)
        if existing is not None:
            for name in ("content_type", "sample_payload", "baseline_request_ref", "auth_context_ref", "source_ref"):
                if getattr(prospective, name) is None:
                    setattr(prospective, name, getattr(item, name))
        for candidate_id in dict.fromkeys([*prospective.candidate_ids, *item.candidate_ids]):
            candidate = self.candidates.get(candidate_id)
            if candidate is None:
                raise ValueError(f"unknown candidate: {candidate_id}")
            self._validate_input_candidate(prospective, candidate)
        if existing is not None:
            if existing.objective_id != item.objective_id:
                raise ValueError("input identity belongs to a different objective")
            merged = _merge_compatible_context(
                existing,
                item,
                ("content_type", "sample_payload", "baseline_request_ref", "auth_context_ref", "source_ref"),
                anchors=("sample_payload", "baseline_request_ref", "source_ref"),
            )
            if not merged:
                raise ValueError("input request context conflicts with existing input")
            for candidate_id in item.candidate_ids:
                if candidate_id not in existing.candidate_ids:
                    existing.candidate_ids.append(candidate_id)
            self._invalidate_inventory_reviews(previous)
            return existing, False
        self.attack_surface_inputs[item.id] = item
        self._invalidate_inventory_reviews(previous)
        return item, True

    @staticmethod
    def _canonical_input(item: AttackSurfaceInput) -> AttackSurfaceInput:
        values = item.to_dict()
        if AttackSurfaceInput.from_dict(values) != item:
            raise ValueError("input id does not match its semantic fingerprint")
        admitted = admit_input_fields(values)
        values.update(admitted)
        values["id"] = ""
        # Đối sánh chuẩn vẫn giữ loại nội dung đã dùng để cố định định danh lịch sử.
        return AttackSurfaceInput(**values)

    def set_input_disposition(
        self,
        input_id: str,
        disposition: InputDisposition,
        *,
        reason: str | None = None,
    ) -> AttackSurfaceInput:
        if disposition not in INPUT_DISPOSITIONS:
            raise ValueError(f"unknown input disposition: {disposition}")
        item = self.attack_surface_inputs.get(input_id)
        objective = self.objective
        if item is None:
            raise ValueError(f"unknown input: {input_id}")
        if (
            objective is None
            or objective.mode != "whole_target"
            or item.objective_id != objective.id
            or item.target_origin != objective.target_origin
        ):
            raise ValueError("input does not belong to the active whole-target objective")
        normalized_reason = _text(reason, limit=300)
        if disposition in {"dropped", "blocked"} and not normalized_reason:
            raise ValueError(f"{disposition} disposition requires a reason")
        if item.disposition in {"analyzed", "dropped"} and disposition != item.disposition:
            raise ValueError("analyzed and dropped inputs are terminal")
        previous = self._inventory_signature()
        if item.disposition == disposition:
            if normalized_reason:
                item.disposition_reason = normalized_reason
            self._invalidate_inventory_reviews(previous)
            return item
        transition = f"{item.disposition}>{disposition}"
        if transition not in item.disposition_transitions:
            item.disposition_transitions.append(transition)
        item.disposition = disposition
        item.disposition_reason = normalized_reason
        self._invalidate_inventory_reviews(previous)
        return item

    def validate_input_candidate(self, input_id: str, candidate: Candidate) -> AttackSurfaceInput:
        # Kiểm tra khả năng liên kết Input với Candidate mà không thay đổi trạng thái.
        item = self.attack_surface_inputs.get(input_id)
        if item is None:
            raise ValueError(f"unknown input: {input_id}")
        self._validate_input_candidate(item, candidate)
        return item

    def _validate_input_candidate(self, item: AttackSurfaceInput, candidate: Candidate) -> None:
        objective = self.objective
        if (objective is None or objective.mode != "whole_target"
                or item.objective_id != objective.id or candidate.objective_id != objective.id):
            raise ValueError("input and candidate must belong to the active objective")
        if item.target_origin != objective.target_origin or candidate_origin(candidate.target) != objective.target_origin:
            raise ValueError("input and candidate must match the active target origin")
        admit_input_fields(item.to_dict())
        for name in ("method", "parameter", "location", "content_type", "baseline_request_ref", "auth_context_ref"):
            left, right = getattr(item, name), getattr(candidate, name)
            if name == "content_type":
                left, right = normalize_media_type(left), normalize_media_type(right)
            elif name == "location":
                left, right = (left.lower() if left else None), (right.lower() if right else None)
            if left is not None and (right is not None or name in {"baseline_request_ref", "auth_context_ref"}) and left != right:
                raise ValueError(f"candidate {name} conflicts with input")
        self._canonical_input(item)
        left = canonical_endpoint(item.endpoint, item.target_origin)
        right = canonical_endpoint(candidate.endpoint, item.target_origin) if candidate.endpoint else None
        if right is not None and left != right:
            raise ValueError("candidate endpoint conflicts with input")

    def link_input_candidate(self, input_id: str, candidate_id: str) -> AttackSurfaceInput:
        candidate = self.candidates.get(candidate_id)
        if candidate is None:
            raise ValueError(f"unknown candidate: {candidate_id}")
        item = self.validate_input_candidate(input_id, candidate)
        previous = self._inventory_signature()
        if candidate_id not in item.candidate_ids:
            item.candidate_ids.append(candidate_id)
        self._invalidate_inventory_reviews(previous)
        return item

    def record_phase_completion(
        self,
        phase: WorkflowPhase,
        *,
        objective_id: str,
        target_origin: str,
        artifact_ref: str,
        no_inputs_discovered: bool = False,
        coverage: dict[str, PhaseCoverage] | None = None,
    ) -> bool:
        objective = self.objective
        marker = WorkflowPhaseCompletion(
            objective_id=objective_id,
            phase=phase,
            target_origin=target_origin,
            artifact_ref=artifact_ref,
            no_inputs_discovered=no_inputs_discovered,
            coverage=(
                dict(coverage)
                if coverage is not None
                else dict(self.phase_coverage.get(
                    self._phase_coverage_key(objective_id, phase), {}
                ))
            ),
        )
        if (
            objective is None
            or objective.mode != "whole_target"
            or objective.id != marker.objective_id
            or objective.target_origin != marker.target_origin
        ):
            raise ValueError("phase completion must match the active objective and target")
        key = marker.key
        existing = self.phase_completions.get(key)
        if existing is not None:
            if existing.to_dict() != marker.to_dict():
                raise ValueError("phase completion is immutable within an objective")
            return False
        self.phase_completions[key] = marker
        self.phase_coverage.pop(key, None)
        self.mark_committed()
        return True

    def validation_completion_error(
        self, candidate_id: str, *, target_origin: str | None,
        evidence_root: Path, policy: Any = None,
    ) -> str | None:
        # Xác định công việc xác minh còn thiếu từ trạng thái chuẩn, không dựa vào dấu hoàn tất Skill.
        # Chấp nhận kết quả, lưu Finding và hoàn tất nhiệm vụ là ba điều kiện riêng biệt.
        from .assessment import accepted_result

        objective = self.objective
        candidate = self.candidates.get(candidate_id)
        if objective is None or candidate is None:
            return "validation requires an active objective and candidate"
        try:
            origin = normalize_target_origin(target_origin)
        except ValueError:
            origin = None
        if not origin or origin != objective.target_origin:
            return "active target origin changed"
        if (not self.candidate_belongs_to_objective(candidate, objective)
                or candidate_origin(candidate.target) != origin):
            return "candidate does not belong to the current objective and target"
        if candidate.endpoint and candidate_origin(urljoin(origin + "/", candidate.endpoint)) != origin:
            return "candidate endpoint is outside the current target"
        result = self.latest_result(candidate.id)
        if result is None or result.outcome not in {"confirmed", "not-confirmed"}:
            return (result.deferred_reason or result.outcome) if result else "no validation result"
        if result.objective_id != objective.id:
            return "latest validation result belongs to another objective"
        if candidate.status not in {"validated", "dismissed"}:
            return f"candidate status is {candidate.status}"
        if any(attempt.get("candidate_id") == candidate.id
               and attempt.get("objective_id") == objective.id
               and attempt.get("status") == "active" for attempt in self.attempts.values()):
            return "validation attempt remains incomplete"
        if not result.evidence_refs or not self.evidence_matches(candidate.id, result.evidence_refs):
            return "registered evidence is missing or belongs to another candidate"
        if not accepted_result(self, candidate, result, policy):
            return "current accepted assessment is unavailable"
        if result.assessment_contract_version >= 2:
            attempt = self.attempts.get(result.attempt_id or "", {})
            if attempt.get("status") != "completed":
                return "validation attempt remains incomplete"
        if any(not self.evidence[ref].is_available_for_resume(evidence_root)
               for ref in result.evidence_refs):
            return "registered evidence is unavailable"
        if result.cleanup_state not in {"not-required", "succeeded"}:
            return f"mutation cleanup unresolved:{result.cleanup_state}"
        if result.coverage_synced is False:
            return "coverage sync pending"
        if result.outcome == "confirmed" and not self.finding_is_persisted(candidate.id):
            return "confirmed finding persistence pending"
        return None

    def candidate_discovery_pending(self, candidate: Candidate) -> bool:
        # Kiểm tra công việc tìm yêu cầu còn mở, kể cả kết quả công cụ chưa được Agent đối chiếu.
        objective = self.objective
        return bool(
            objective is not None and objective.mode == "whole_target"
            and self.candidate_belongs_to_objective(candidate, objective)
            and candidate.status == "deferred" and candidate.discovery_next_step
            and self.latest_result(candidate.id) is None
            and not any(row.get("candidate_id") == candidate.id for row in self.attempts.values())
        )

    # ===== TỔNG HỢP CÔNG VIỆC CÒN LẠI =====
    def whole_target_status(
        self,
        *,
        target_origin: str | None,
        available_phases: frozenset[str],
        validator_classes: frozenset[str],
        coverage_sync_available: bool,
        invalid_evidence_candidate_ids: frozenset[str] = frozenset(),
        generic_eligible_candidate_ids: frozenset[str] = frozenset(),
        validation_errors: dict[str, str | None] | None = None,
        validation_admission_errors: dict[str, str | None] | None = None,
        discovery_artifact_errors: dict[str, str] | None = None,
        retry_candidate_ids: frozenset[str] = frozenset(),
    ) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
        # Tổng hợp tiến độ, công việc có thể làm và điểm chặn của mục tiêu toàn hệ thống.
        # Danh sách thử lại phải qua kiểm tra của Runtime; chờ LLM quyết định chưa phải quyền thực thi.
        # Chỉ đánh giá mục tiêu toàn hệ thống còn khớp origin đang hoạt động.
        objective = self.objective
        if objective is None or objective.mode != "whole_target":
            return "not_applicable", (), ()
        try:
            current_origin = normalize_target_origin(target_origin)
        except ValueError:
            current_origin = None
        if not current_origin or current_origin != objective.target_origin:
            return "blocked", (), ("active target origin changed",)

        # Thu công việc và điểm chặn từ nguồn khám phá, rồi xác định các giai đoạn đã hoàn tất.
        actionable: list[str] = []
        decisions: list[str] = []
        blockers: list[str] = []
        if self.discovery_restore_invalid:
            blockers.append(self.source_completion_error() or 'discovery metadata restore failed')
        for source in self.objective_sources():
            if source.unresolved:
                if source.disposition == 'pending':
                    actionable.append('source:' + source.id)
                else:
                    blockers.append(f'source:{source.id}:{source.disposition}:{source.stop_reason or "unresolved"}')
        normalized_validators = frozenset(
            normalize_candidate_class(item) for item in validator_classes
        )
        completed = self.completed_phases(objective)
        objective_inputs = self.objective_inputs()
        input_analysis_marker = self.phase_completions.get(
            f"{objective.id}:input_analysis"
        )
        if (
            "input_analysis" in completed
            and not objective_inputs
            and (
                input_analysis_marker is None
                or not input_analysis_marker.no_inputs_discovered
            )
        ):
            blockers.append(
                "input analysis has no recorded inputs or explicit no-input attestation"
            )
        # Xét giai đoạn bắt buộc theo thứ tự và yêu cầu sửa hiện vật nếu mốc cũ không còn hợp lệ.
        for phase in REQUIRED_WHOLE_TARGET_PHASES:
            if phase in completed:
                if reason := (discovery_artifact_errors or {}).get(phase):
                    blockers.append(f"phase artifact repair required:{phase}: {reason}")
                continue
            if phase in available_phases:
                if phase == "input_analysis" and any(
                    item.disposition == "blocked" for item in objective_inputs
                ) and not any(item.disposition == "pending" for item in objective_inputs):
                    blockers.append("input analysis is blocked by unresolved inventory inputs")
                else:
                    actionable.append(f"phase:{phase}")
            else:
                blockers.append(f"required phase unavailable:{phase}")
            # Giai đoạn sau phụ thuộc giai đoạn này; chưa đưa vào công việc có thể làm khi bước trước còn mở.
            break

        # Bổ sung Input còn chờ phân tích sau Enumeration; Input bị chặn được giữ thành trở ngại.
        for item in objective_inputs:
            if item.disposition == "pending":
                if (
                    "enumeration" in completed
                    and "input_analysis" in available_phases
                ):
                    actionable.append(f"input:{item.id}")
            elif item.disposition == "blocked":
                blockers.append(f"input:{item.id}:{item.disposition_reason or 'blocked'}")

        # Với từng Candidate, xét dọn dẹp, khả năng xác minh, khám phá thêm và quyết định thử lại.
        terminal_outcomes = {"confirmed", "not-confirmed"}
        for candidate in self.objective_candidates():
            result = self.latest_result(candidate.id)
            if result and result.cleanup_state == "pending":
                actionable.append(f"cleanup:{candidate.id}")
            elif result and result.cleanup_state in {"failed", "requires-user-action"}:
                blockers.append(
                    f"mutation cleanup requires operator action:{candidate.id}:"
                    f"{result.cleanup_state}"
                )
            elif result and result.cleanup_state in {"unknown", "not-attempted"}:
                blockers.append(f"mutation effects/cleanup unresolved:{candidate.id}:{result.cleanup_state}")
            if (candidate.status in {"new", "queued", "validating"}
                    or candidate.status == "deferred" and not candidate.deferred_reason and result is None
                    and candidate.id in generic_eligible_candidate_ids):
                if candidate.candidate_class in normalized_validators or candidate.id in generic_eligible_candidate_ids:
                    reason = (validation_admission_errors or {}).get(candidate.id)
                    if reason:
                        blockers.append(f"candidate admission blocked:{candidate.id}:{reason}")
                    else:
                        actionable.append(f"candidate:{candidate.id}")
                else:
                    blockers.append(f"candidate validator unavailable:{candidate.id}")
                continue
            if self.candidate_discovery_pending(candidate) and "input_analysis" in available_phases:
                actionable.append(f"candidate-discovery:{candidate.id}")
                continue
            if candidate.id in retry_candidate_ids:
                decision = self.retry_decision(candidate.id)
                if decision is None:
                    decisions.append(candidate.id)
                elif decision["decision"] == "retry":
                    actionable.append(f"candidate:{candidate.id}")
                    continue
            if candidate.status == "deferred":
                reason = (result.deferred_reason or result.outcome) if result else candidate.deferred_reason
                blockers.append(f"candidate deferred:{candidate.id}:{reason or 'condition not recorded'}")
                continue
            if candidate.status == "dismissed" and (
                result is None or result.outcome not in terminal_outcomes
            ):
                blockers.append(f"candidate dismissed without terminal result:{candidate.id}")
                continue
            if result is None or result.outcome not in terminal_outcomes:
                blockers.append(f"candidate lacks terminal result:{candidate.id}")
                continue
            if validation_errors is not None:
                # Runtime cung cấp cùng kết luận dùng cho Direct và mục tiêu được yêu cầu.
                # Hàm này chỉ tổng hợp công việc tiếp theo.
                reason = validation_errors.get(candidate.id, "validation verdict unavailable")
                if reason == "confirmed finding persistence pending":
                    actionable.append(f"finding:{candidate.id}")
                elif reason == "coverage sync pending":
                    if not candidate.endpoint:
                        blockers.append(f"coverage sync lacks candidate endpoint:{candidate.id}")
                    elif coverage_sync_available:
                        actionable.append(f"coverage-sync:{candidate.id}")
                    else:
                        blockers.append(f"coverage sync unavailable:{candidate.id}")
                elif reason and not reason.startswith("mutation cleanup unresolved:"):
                    repairable_evidence = reason in {
                        "registered evidence is missing or belongs to another candidate",
                        "registered evidence is unavailable",
                        "current accepted assessment is unavailable",
                        "latest validation result belongs to another objective",
                    }
                    if repairable_evidence and candidate.candidate_class in normalized_validators:
                        actionable.append(f"revalidate:{candidate.id}")
                    else:
                        blockers.append(f"candidate validation unresolved:{candidate.id}:{reason}")
                continue
            evidence_required = result.outcome == "confirmed" or bool(result.evidence_refs)
            evidence_invalid = (
                candidate.id in invalid_evidence_candidate_ids
                or (evidence_required and not self.evidence_matches(
                    candidate.id, result.evidence_refs
                ))
            )
            if evidence_invalid:
                if candidate.candidate_class in normalized_validators:
                    actionable.append(f"revalidate:{candidate.id}")
                else:
                    blockers.append(f"candidate evidence unavailable:{candidate.id}")
                continue
            if result.coverage_synced is False:
                if not candidate.endpoint:
                    blockers.append(f"coverage sync lacks candidate endpoint:{candidate.id}")
                elif coverage_sync_available:
                    actionable.append(f"coverage-sync:{candidate.id}")
                else:
                    blockers.append(f"coverage sync unavailable:{candidate.id}")
                continue
            if result.outcome == "confirmed" and not self.finding_is_persisted(
                candidate.id
            ):
                actionable.append(f"finding:{candidate.id}")

        # Ưu tiên trả công việc có thể làm; nếu không có thì phân biệt chờ quyết định, bị chặn và hoàn tất.
        if actionable:
            return "actionable", tuple(actionable), tuple(blockers)
        if decisions:
            # Chờ cân nhắc là quyết định của LLM, chưa phải một lượt xác minh có thể thực thi.
            return "decision_pending", (), tuple(blockers)
        if blockers:
            return "blocked", (), tuple(blockers)
        if all(phase in completed for phase in REQUIRED_WHOLE_TARGET_PHASES):
            return "completed", (), ()
        return "actionable", (), ("required workflow phase remains incomplete",)

    def set_candidate_status(self, candidate_id: str, status: CandidateStatus) -> Candidate:
        if not is_candidate_status(status):
            raise ValueError(f"unknown candidate status: {status}")
        candidate = self.candidates.get(candidate_id)
        if candidate is None:
            raise ValueError(f"unknown candidate: {candidate_id}")
        candidate.status = status
        if status in {"new", "queued", "validating"}:
            self.active_candidate_ids.add(candidate_id)
        else:
            self.active_candidate_ids.discard(candidate_id)
        return candidate

    # ===== GHI NHẬN KẾT QUẢ VÀ ĐIỀU KIỆN FINDING =====
    # Ghi kết quả xác minh và chuyển trạng thái Candidate, tránh ghi trùng cùng kết quả.
    def add_validation_result(
        self,
        result: ValidationResult,
        *,
        force: bool = False,
    ) -> bool:
        # Kiểm tra Candidate và khai báo dọn dẹp trước khi xác định trạng thái tiếp theo.
        if result.candidate_id not in self.candidates:
            raise ValueError(f"unknown candidate: {result.candidate_id}")
        result.validate_cleanup_submission()
        terminal_status: CandidateStatus = (
            "deferred"
            if result.outcome
            in {
                "blocked", "insufficient-evidence", "deferred",
                "browser-required", "authorization-required",
            }
            else "validated"
        )
        # So dấu vân tay với kết quả gần nhất; lần gửi lặp chỉ bổ sung thông tin được phép.
        fingerprint = validation_result_fingerprint(result)
        if not force:
            existing = self.latest_result(result.candidate_id)
            if (existing and existing.objective_id == result.objective_id
                    and validation_result_fingerprint(existing) == fingerprint):
                for field_name in (
                    "cleanup_status", "cleanup_state", "deferred_reason", "notes",
                ):
                    value = getattr(result, field_name)
                    if value is not None:
                        setattr(existing, field_name, value)
                if self.candidates[result.candidate_id].status == "validating":
                    self.set_candidate_status(result.candidate_id, terminal_status)
                self.mark_committed()
                return False
        # Nhận kết quả mới, cập nhật Candidate và đánh dấu thay đổi cần lưu.
        self.validation_results.append(result)
        self.set_candidate_status(result.candidate_id, terminal_status)
        self.mark_committed()
        return True

    # Đăng ký Evidence cho Candidate đã biết; kiểm tra nguồn và nội dung nằm ở đường tiếp nhận công cụ.
    def add_evidence(self, artifact: EvidenceArtifact) -> None:
        if artifact.candidate_id not in self.candidates:
            raise ValueError(f"unknown candidate: {artifact.candidate_id}")
        self.evidence[artifact.id] = artifact

    def evidence_matches(self, candidate_id: str, refs: list[str]) -> bool:
        return bool(refs) and all(
            (artifact := self.evidence.get(ref)) is not None
            and artifact.candidate_id == candidate_id
            for ref in refs
        )

    def relevant_candidate_classes(self) -> frozenset[str]:
        return frozenset(
            candidate.candidate_class
            for candidate_id, candidate in self.candidates.items()
            if candidate_id in self.active_candidate_ids
            and candidate.status in {"new", "queued", "validating"}
        )

    def latest_result(self, candidate_id: str) -> ValidationResult | None:
        return next(
            (
                result
                for result in reversed(self.validation_results)
                if result.candidate_id == candidate_id
            ),
            None,
        )

    # Kiểm tra điều kiện ghi nhận Finding
    def eligible_for_finding(self, candidate_id: str) -> bool:
        result = self.latest_result(candidate_id)
        if result is not None and result.assessment_contract_version >= 2:
            from src.workflow.assessment import accepted_result
            candidate = self.candidates.get(candidate_id)
            if candidate is None or not accepted_result(self, candidate, result):
                return False
        return (
            result is not None
            and result.outcome == "confirmed"
            and result.coverage_synced is not False
            and self.evidence_matches(candidate_id, result.evidence_refs)
        )

    def finding_is_persisted(self, candidate_id: str) -> bool:
        # Kiểm tra báo cáo đã lưu có khớp kết quả xác minh mới nhất của Candidate hay không.
        result = self.latest_result(candidate_id)
        return bool(
            result is not None
            and result.outcome == "confirmed"
            and self.persisted_findings.get(candidate_id)
            == validation_result_fingerprint(result)
        )

    def mark_finding_persisted(self, candidate_id: str) -> None:
        # Chỉ ghi nhận Finding đã lưu sau khi thao tác ghi báo cáo thành công.
        if not self.eligible_for_finding(candidate_id):
            raise ValueError(
                "candidate is not eligible for persisted finding registration"
            )
        result = self.latest_result(candidate_id)
        assert result is not None
        self.persisted_findings[candidate_id] = validation_result_fingerprint(result)
        self.mark_committed()

    def __deepcopy__(self, memo):
        # Bản chụp yêu cầu không sở hữu tác vụ chờ hay khóa ghi của trạng thái đang chạy.
        other = type(self)()
        memo[id(self)] = other
        for item in fields(self):
            if item.name not in {"mutation_lock", "retired", "lifecycle_lock"}:
                setattr(other, item.name, deepcopy(getattr(self, item.name), memo))
        return other

    def retire_generation(self) -> None:
        with self.lifecycle_lock:
            self.retired.set()
            self.generation = uuid.uuid4().hex
            self.retired = asyncio.Event()

    def clear(self) -> None:
        self.retire_generation()
        self.scanner_jobs.clear()
        self.scanner_observations.clear()
        self.objective = None
        self.attempts.clear()
        self.evidence_recovery.clear()
        self.retry_decisions.clear()
        self.selected_sources.clear()
        self.evidence_sources.clear()
        self.candidates.clear()
        self.validation_results.clear()
        self.evidence.clear()
        self.attack_surface_inputs.clear()
        self.endpoints.clear()
        self.discovery_sources.clear()
        self.discovery_provenance.clear()
        self.discovery_restore_invalid = False
        self.phase_completions.clear()
        self.phase_coverage.clear()
        self.active_candidate_ids.clear()
        self.completed_skills.clear()
        self.completed_artifacts.clear()
        self.persisted_findings.clear()
        self.current_phase = None

    def replace_from(self, other: WorkflowState) -> None:
        self.retire_generation()
        self.scanner_jobs = deepcopy(other.scanner_jobs)
        self.scanner_observations = dict(other.scanner_observations)
        self.attempts = deepcopy(other.attempts)
        self.evidence_recovery = deepcopy(other.evidence_recovery)
        self.retry_decisions = deepcopy(other.retry_decisions)
        self.selected_sources = deepcopy(other.selected_sources)
        self.evidence_sources = deepcopy(other.evidence_sources)
        self.version = other.version
        self.objective = other.objective
        self.candidates = dict(other.candidates)
        self.validation_results = list(other.validation_results)
        self.evidence = dict(other.evidence)
        self.attack_surface_inputs = dict(other.attack_surface_inputs)
        self.endpoints = dict(other.endpoints)
        self.discovery_sources = dict(other.discovery_sources)
        self.discovery_provenance = dict(other.discovery_provenance)
        self.discovery_restore_invalid = other.discovery_restore_invalid
        self.phase_completions = dict(other.phase_completions)
        self.phase_coverage = {
            key: dict(records) for key, records in other.phase_coverage.items()
        }
        self.active_candidate_ids = set(other.active_candidate_ids)
        self.completed_skills = set(other.completed_skills)
        self.completed_artifacts = dict(other.completed_artifacts)
        self.persisted_findings = dict(other.persisted_findings)
        self.current_phase = other.current_phase

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner_jobs": deepcopy(list(self.scanner_jobs.values())),
            "endpoints": [row.to_dict() for row in self.endpoints.values()],
            "discovery_sources": [row.to_dict() for row in self.discovery_sources.values()],
            "discovery_provenance": [row.to_dict() for row in self.discovery_provenance.values()],
            "discovery_restore_invalid": self.discovery_restore_invalid,
            "scanner_observations": dict(self.scanner_observations),
            "version": self.version,
            "attempts": deepcopy(self.attempts),
            "evidence_recovery": deepcopy(self.evidence_recovery),
            "retry_decisions": deepcopy(self.retry_decisions),
            "selected_sources": deepcopy(self.selected_sources),
            "evidence_sources": deepcopy(self.evidence_sources),
            "objective": self.objective.to_dict() if self.objective else None,
            "candidates": [self.candidates[key].to_dict() for key in sorted(self.candidates)],
            "validation_results": [result.to_dict() for result in self.validation_results],
            "evidence": [self.evidence[key].to_dict() for key in sorted(self.evidence)],
            "attack_surface_inputs": [
                self.attack_surface_inputs[key].to_dict()
                for key in sorted(self.attack_surface_inputs)
            ],
            "phase_completions": [
                self.phase_completions[key].to_dict()
                for key in sorted(self.phase_completions)
            ],
            "phase_coverage": {
                key: {
                    dimension: item.to_dict()
                    for dimension, item in sorted(records.items())
                }
                for key, records in sorted(self.phase_coverage.items())
            },
            "active_candidate_ids": sorted(self.active_candidate_ids),
            "completed_skills": sorted(self.completed_skills),
            "completed_artifacts": dict(sorted(self.completed_artifacts.items())),
            "persisted_findings": dict(sorted(self.persisted_findings.items())),
            "current_phase": self.current_phase,
        }

    # Khôi phục trạng thái quy trình và đánh dấu các lượt xác minh đang dở là gián đoạn
    @classmethod
    def from_dict(cls, value: Any) -> WorkflowState:
        state = cls()
        if not isinstance(value, dict):
            return state
        # Metadata từ bộ tạo đã ngừng dùng chỉ là lịch sử; không mở, đưa vào Prompt hay tính Coverage.
        raw_observations = value.get('scanner_observations', {})
        if isinstance(raw_observations, dict) and len(raw_observations) <= 8192:
            state.scanner_observations = {key: scope for key, scope in raw_observations.items()
                if isinstance(key, str) and re.fullmatch(r'[0-9a-f]{64}', key)
                and isinstance(scope, str) and re.fullmatch(r'[0-9a-f]{64}', scope)}
        raw_jobs = value.get('scanner_jobs', [])
        if isinstance(raw_jobs, list):
            for row in raw_jobs[-32:]:
                if (isinstance(row, dict) and isinstance(row.get('job_id'), str)
                        and re.fullmatch(r'scan_[0-9a-f]{32}', row['job_id'])
                        and len(json.dumps(row)) <= 48 * 1024):
                    state.scanner_jobs[row['job_id']] = deepcopy(row)
        version = value.get("version", 1)
        if isinstance(version, int) and not isinstance(version, bool) and version > 0:
            # Phiên bản 1 chưa đăng ký Evidence hoặc tách trường hợp kiểm thử.
            # Vẫn nạp lịch sử nhưng tham chiếu Evidence tự do không đủ điều kiện tạo Finding mới.
            state.version = max(8, version)

        selected = value.get("selected_sources", {})
        if isinstance(selected, dict) and len(selected) <= 256 and len(json.dumps(selected)) <= 16 * 1024 * 1024:
            state.selected_sources = deepcopy(selected)
        raw_attempts = value.get("attempts", {})
        if isinstance(raw_attempts, dict):
            state.attempts = deepcopy({key: row for key, row in raw_attempts.items()
                                      if isinstance(key, str) and isinstance(row, dict)})
            for row in state.attempts.values():
                if row.get("status") == "active":
                    row["status"] = "interrupted"
        # Khôi phục mục tiêu và ngân sách sửa Evidence; quyết định thử lại vẫn gắn đúng phiên bản kết quả.
        state.objective = WorkflowObjective.from_dict(value.get("objective"))
        from src.workflow.evidence.recovery import restored_budgets
        state.evidence_recovery = restored_budgets(value.get("evidence_recovery"), state.attempts)
        raw_decisions = value.get("retry_decisions", {})
        if isinstance(raw_decisions, dict):
            for key, row in raw_decisions.items():
                if not isinstance(key, str) or not isinstance(row, dict):
                    continue
                try:
                    decision = state.normalize_retry_decision({k: row.get(k) for k in ("decision", "reason")})
                except ValueError:
                    continue
                if all(isinstance(row.get(k), str) for k in ("candidate_binding", "result_fingerprint")):
                    state.retry_decisions[key] = {**decision, **{k: row.get(k) for k in
                        ("objective_id", "candidate_binding", "result_fingerprint")}}

        # Khôi phục Candidate theo định danh đã lưu trước khi dựng các liên kết phụ thuộc.
        raw_candidates = value.get("candidates", [])
        if isinstance(raw_candidates, dict):
            raw_candidates = list(raw_candidates.values())
        saved_statuses: dict[str, CandidateStatus] = {}
        if isinstance(raw_candidates, list):
            for raw in raw_candidates:
                if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not raw["id"]:
                    # Không tự tạo định danh cho bản ghi thiếu mã vì sẽ làm mất liên kết lịch sử.
                    continue
                candidate = Candidate.from_dict(raw)
                if candidate is not None:
                    # Khôi phục định danh đã chấp nhận; gộp dữ liệu như khi chạy có thể làm hỏng liên kết cũ.
                    if candidate.id in state.candidates:
                        raise ValueError(f"duplicate persisted candidate id: {candidate.id}")
                    state.candidates[candidate.id] = candidate
                    if candidate.status in {"new", "queued", "validating"}:
                        state.active_candidate_ids.add(candidate.id)
                    if isinstance(raw, dict) and "status" in raw:
                        saved_statuses[candidate.id] = candidate.status

        # Nạp Evidence, quan hệ nguồn và Input; chỉ gắn Evidence cho Candidate đang có.
        raw_results = value.get("validation_results", [])
        raw_evidence = value.get("evidence", [])
        if isinstance(raw_evidence, list):
            for raw in raw_evidence:
                artifact = EvidenceArtifact.from_dict(raw)
                if artifact is not None and artifact.candidate_id in state.candidates:
                    state.add_evidence(artifact)
        raw_inputs = value.get("attack_surface_inputs", [])
        parents = value.get("evidence_sources", {})
        if isinstance(parents, dict):
            state.evidence_sources = {key: list(ids) for key, ids in parents.items()
                if key in state.evidence and isinstance(ids, list) and len(ids) <= 32
                and all(isinstance(x, str) for x in ids) and len(set(ids)) == len(ids)}
        if isinstance(raw_inputs, list):
            for raw in raw_inputs:
                if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not raw["id"]:
                    continue
                item = AttackSurfaceInput.from_dict(raw)
                if item is not None:
                    if item.id in state.attack_surface_inputs:
                        raise ValueError(f"duplicate persisted input id: {item.id}")
                    state.attack_surface_inputs[item.id] = item
        # Khôi phục mốc hoàn tất và Coverage theo phiên bản, không tạo lại thao tác đã thực hiện.
        raw_phases = value.get("phase_completions", [])
        allow_legacy_coverage = (
            not isinstance(version, bool)
            and isinstance(version, int)
            and 0 < version < 4
        )
        if isinstance(raw_phases, list):
            for raw in raw_phases:
                marker = WorkflowPhaseCompletion.from_dict(
                    raw, allow_legacy_coverage=allow_legacy_coverage
                )
                if marker is not None:
                    state.phase_completions[marker.key] = marker
        raw_phase_coverage = value.get("phase_coverage", {})
        if isinstance(raw_phase_coverage, dict):
            for key, raw_records in raw_phase_coverage.items():
                if not isinstance(key, str) or not isinstance(raw_records, dict):
                    continue
                if key in state.phase_completions:
                    continue
                phase = key.rpartition(":")[2]
                allowed_dimensions = set(PHASE_COVERAGE_DIMENSIONS.get(phase, ()))
                if not allowed_dimensions:
                    continue
                records: dict[str, PhaseCoverage] = {}
                for dimension, raw_record in raw_records.items():
                    parsed = PhaseCoverage.from_dict(raw_record)
                    if (
                        isinstance(dimension, str)
                        and dimension in allowed_dimensions
                        and parsed is not None
                    ):
                        records[dimension] = parsed
                if records:
                    state.phase_coverage[key] = records
        if isinstance(raw_results, list):
            for raw in raw_results:
                result = ValidationResult.from_dict(raw)
                if result is not None and result.candidate_id in state.candidates:
                    # Giữ nguyên lượt kiểm thử lại có chủ ý và khai báo dọn dẹp lịch sử.
                    # Kiểm tra nhất quán cho kết quả mới không được viết lại quá khứ.
                    state.validation_results.append(result)
                    state.set_candidate_status(result.candidate_id,
                        "validated" if result.outcome in {"confirmed", "not-confirmed"} else "deferred")

        # Phát lại kết quả dựng lịch sử; trạng thái Candidate lưu có thể phản ánh lần xếp hàng hoặc chạy sau đó.
        for candidate_id, status in saved_statuses.items():
            state.set_candidate_status(candidate_id, status)

        active = value.get("active_candidate_ids")
        if isinstance(active, list) and all(isinstance(item, str) for item in active):
            state.active_candidate_ids = {
                item
                for item in active
                if item in state.candidates
                and state.candidates[item].status in {"new", "queued", "validating"}
            }
        completed = value.get("completed_skills")
        if isinstance(completed, list) and all(isinstance(item, str) for item in completed):
            state.completed_skills.update(
                normalize_metadata_name(item) for item in completed if item.strip()
            )
        artifacts = value.get("completed_artifacts")
        if isinstance(artifacts, dict):
            for name, path in artifacts.items():
                if isinstance(name, str) and isinstance(path, str):
                    canonical = normalize_metadata_name(name)
                    if canonical in state.completed_skills:
                        safe_path = _text(path)
                        if safe_path:
                            state.completed_artifacts[canonical] = safe_path
        # Nhận dấu báo cáo đã lưu và đối chiếu lại các mục tiêu có kết quả kết thúc.
        persisted_findings = value.get("persisted_findings")
        if isinstance(persisted_findings, dict):
            for candidate_id, fingerprint in persisted_findings.items():
                if (
                    isinstance(candidate_id, str)
                    and candidate_id in state.candidates
                    and isinstance(fingerprint, str)
                    and len(fingerprint) == 64
                ):
                    state.persisted_findings[candidate_id] = fingerprint
        phase = value.get("current_phase")
        if isinstance(phase, str):
            state.current_phase = _text(phase, limit=80)
        if state.objective is not None:
            for goal in state.objective.requested_goals:
                if goal.status not in {"tested_confirmed", "tested_not_confirmed"}:
                    continue
                candidates = state.objective_goal_candidates(goal)
                if not candidates or len(candidates) != len(goal.candidate_ids) or any(
                    (result := state.latest_result(candidate.id)) is None
                    or result.objective_id != state.objective.id
                    or result.outcome not in {"confirmed", "not-confirmed"}
                    or not state.evidence_matches(candidate.id, result.evidence_refs)
                    for candidate in candidates
                ):
                    state.set_requested_goal_status(
                        goal, "pending", reason="Persisted terminal goal lacks valid candidate/result linkage.",
                    )
        # Nạp danh mục khám phá sau khi các đối tượng Workflow liên quan đã có.
        from .discovery.inventory import restore_discovery
        restore_discovery(state, value)
        return state


def candidate_origin(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return HTTPOrigin.from_url(value).as_url()
    except ValueError:
        return None


_DROPPED_INPUT_REVIEW_REASON_RE = re.compile(
    r"\b(?:review(?:ed)?|duplicate|out[- ]of[- ]scope|not in scope|"
    r"not applicable|no user[- ]controlled|not a valid input|false positive|"
    r"irrelevant|excluded after review)\b",
    re.IGNORECASE,
)


def _dropped_input_reviewable(item: AttackSurfaceInput) -> bool:
    return bool(item.disposition_reason and _DROPPED_INPUT_REVIEW_REASON_RE.search(
        item.disposition_reason
    ))


def is_candidate_status(value: str) -> TypeGuard[CandidateStatus]:
    return value in CANDIDATE_STATUSES


def is_validation_outcome(value: str) -> TypeGuard[ValidationOutcome]:
    return value in VALIDATION_OUTCOMES
