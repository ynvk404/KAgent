# Nhận diện phạm vi tạm của sự kiện; dấu nhận diện này không cấp quyền thực thi.
from __future__ import annotations

import hashlib
from typing import Any

from src.permission.runtime.execution import policy_for
from src.workflow.state import candidate_origin


def runtime_scope(agent: Any) -> str:
    # Đọc phạm vi chuẩn hiện tại mà không đồng bộ hoặc thay đổi quyền.
    engagement = getattr(agent, 'engagement_state', None)
    policy = policy_for(getattr(agent, 'prompter', None))
    objective = getattr(getattr(agent, 'workflow', None), 'objective', None)
    return hashlib.sha256(str((candidate_origin(agent.target.base_url()),
        getattr(agent.target, 'revision', None), getattr(engagement, 'revision', None),
        getattr(getattr(engagement, 'http_permissions', None), 'epoch', None),
        getattr(policy, 'session_id', None), objective.id if objective else None,
        getattr(getattr(agent, 'workflow', None), 'generation', None))).encode()).hexdigest()
