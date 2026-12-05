# Chụp dấu hồ sơ để phát hiện Workflow thay đổi trong lúc lưu hoặc lập báo cáo.
from __future__ import annotations

import hashlib
import json
from typing import Any

from src.workflow.state import WorkflowState


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def review_snapshot(state: WorkflowState, candidate_id: str) -> str:
    # So sánh đầy đủ hồ sơ xem xét mà vẫn giữ cách tính dấu lịch sử.
    # Vị trí kết quả phân biệt lượt kiểm tra lại giống nội dung; digest chưa là bằng chứng hoặc quyền phân loại.
    candidate = state.candidates[candidate_id]
    identity = candidate.to_dict()
    identity.pop("status")  # record_result tự thay đổi trạng thái Candidate trong Workflow.
    result = state.latest_result(candidate_id)
    refs = result.evidence_refs if result else [
        item.id for item in state.evidence.values() if item.candidate_id == candidate_id
    ]
    return digest({
        "candidate": identity,
        "result": result.to_dict() if result else None,
        "position": sum(r.candidate_id == candidate_id for r in state.validation_results),
        "evidence": [state.evidence[ref].to_dict() if ref in state.evidence else None for ref in refs],
    })


def confirmation_binding(state: WorkflowState, candidate_id: str) -> str:
    result = state.latest_result(candidate_id)
    if result is not None and result.assessment_contract_version >= 2:
        return result.assessment_binding or ""
    return review_snapshot(state, candidate_id)
