from dataclasses import dataclass, field
import ipaddress
import re
from typing import Any, List, Optional, TypedDict

from src.skills.registry import (
    CANDIDATE_CLASS_ALIASES,
    Skill,
    normalize_candidate_class,
)
from src.target.target import Target
from src.workflow.validation.route import ValidationRoute
from src.agent.validation_guidance import expert_attempt_preparation


# Kết quả lập kế hoạch: Skill đề xuất, lý do, hướng dẫn và Candidate liên quan.
@dataclass
class DecisionPlan:
    recommended_skill: Optional[str]
    reason: str
    risk: str
    checklist: List[str]
    guidance: str
    candidate_id: Optional[str] = None

@dataclass(frozen=True)
class PlannerCandidate:
    id: str
    candidate_class: str
    status: str
    endpoint: str | None = None
    priority: str | None = None
    latest_outcome: str | None = None
    deferred_reason: str | None = None
    evidence_count: int = 0
    coverage_synced: bool | None = None
    generic_startable: bool | None = None
    validation_ready: bool | None = None
    validation_complete: bool | None = None
    completion_action: str | None = None
    validation_action: str | None = None
    discovery_next_step: str | None = None
    discovery_attempt_ref: str | None = None
    retry_decision: dict[str, str] | None = None


@dataclass(frozen=True)
class PlannerGoal:
    id: str
    candidate_class: str
    status: str
    candidate_ids: tuple[str, ...] = ()
    reason: str | None = None
    review_ready: bool = False
    review_artifact_ref: str | None = None

# Ngữ cảnh lập kế hoạch: tổng hợp mục tiêu, Candidate và trạng thái hiện tại để Planner chọn công việc tiếp theo.
@dataclass(frozen=True)
class PlannerContext:
    active_skills: frozenset[str] = frozenset()
    candidate_classes: frozenset[str] = frozenset()
    completed_skills: frozenset[str] = frozenset()
    candidates: tuple[PlannerCandidate, ...] = ()
    objective_mode: str | None = None
    objective_id: str | None = None
    target_origin: str | None = None
    completed_phases: frozenset[str] = frozenset()
    pending_input_count: int = 0
    blocked_input_count: int = 0
    coverage_sync_candidate_ids: tuple[str, ...] = ()
    pending_finding_candidate_ids: tuple[str, ...] = ()
    revalidation_candidate_ids: tuple[str, ...] = ()
    pending_cleanup_candidate_ids: tuple[str, ...] = ()
    workflow_status: str | None = None
    workflow_blockers: tuple[str, ...] = ()
    phase_completion_readiness: dict[str, Any] | None = None
    validation_routes: dict[str, ValidationRoute] = field(default_factory=dict)
    requested_goals: tuple[PlannerGoal, ...] = ()
    goal_validation_routes: dict[str, ValidationRoute] = field(default_factory=dict)
    selected_capture_ids: tuple[str, ...] = ()
    repair_candidate_ids: tuple[str, ...] = ()
    pending_source_count: int = 0
    selected_pending_source_count: int = 0
    discovery_obligation_pending: bool = False
    next_source_id: str | None = None
    next_source_selected: bool = False
    next_source_disposition: str | None = None

    @property
    def structured_phase(self) -> str | None:
        """Current work, including artifact repair and late inputs; never display phase."""
        if self.objective_mode != "whole_target":
            return None
        readiness = self.phase_completion_readiness or {}
        if readiness.get("phase") in {"recon", "enumeration", "input_analysis"}:
            return readiness["phase"]
        for phase in ("recon", "enumeration", "input_analysis"):
            if phase not in self.completed_phases:
                return phase
        return "input_analysis" if (self.pending_input_count or self.blocked_input_count
                                    or any(c.discovery_next_step for c in self.candidates)) else "validation"


class SkillRecommendation(TypedDict):
    name: str
    reason: str


class IntentScore(TypedDict):
    skill_name: str
    score: int
    strong_count: int
    explicit_count: int
    candidate_count: int
    prerequisite_count: int
    hits: List[str]


STRONG_KEYWORD_WEIGHT = 5
WEAK_KEYWORD_WEIGHT = 1
EXPLICIT_SKILL_WEIGHT = 20
CANDIDATE_CLASS_WEIGHT = 10
PREREQUISITE_WEIGHT = 2
STAGE_WEIGHT = 1
MIN_RECOMMEND_SCORE = 5

GENERIC_TRIGGER_TERMS = frozenset(
    {
        "candidate",
        "candidates",
        "check",
        "endpoint",
        "endpoints",
        "route",
        "routes",
        "scan",
        "test",
    }
)

_HOST_TOKEN_RE = re.compile(
    r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b",
    re.IGNORECASE,
)
_HOST_LABEL_RE = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
    re.IGNORECASE,
)
_FILE_SUFFIXES = {
    "cjs",
    "conf",
    "config",
    "css",
    "go",
    "html",
    "ini",
    "java",
    "js",
    "json",
    "jsx",
    "md",
    "mjs",
    "php",
    "rb",
    "sql",
    "toml",
    "ts",
    "tsx",
    "txt",
    "xml",
    "yaml",
    "yml",
}

HIGH_RISK_TERMS = [
    "exploit",
    "rce",
    "sqlmap",
    "nuclei",
    "ffuf",
    "masscan",
    "bruteforce",
    "brute force",
    "delete",
    "dos",
    "ddos",
    "fuzz",
]

WORKFLOW_TERMS = [
    "next",
    "test",
    "scan",
    "recon",
    "enumerate",
    "hunt",
    "check",
    "verify",
    "exploit",
    "poc",
    "bug",
    "vuln",
    "vulnerability",
    "endpoint",
    "api",
    "auth",
    "authorization",
    "finding",
]

INFORMATIONAL_PATTERNS = (
    re.compile(r"^(?:what is|what are|define|explain|meaning of)\b"),
    re.compile(r"^(?:what(?:'s| is) the )?difference between\b"),
    re.compile(r"^how (?:does|do|is|are|can)\b"),
)

OPERATIONAL_ACTION_TERMS = (
    "analyze",
    "check",
    "enumerate",
    "exploit",
    "inspect",
    "probe",
    "recon",
    "scan",
    "test",
    "validate",
    "verify",
)

# Hàm lập kế hoạch chính: chọn nhánh xử lý theo yêu cầu và trạng thái hiện tại, trả về DecisionPlan hoặc None.
def build_decision_plan(
    user_msg: str,
    skills: List[Skill],
    target: Target,
    context: PlannerContext | None = None,
) -> Optional[DecisionPlan]:
    text = user_msg.strip()

    if not text:
        return None
    
    # Nếu đã chọn Capture nhưng chưa có Candidate, ưu tiên đọc thông tin Capture trước khi lập kế hoạch tiếp.
    if context is not None and context.selected_capture_ids and not context.candidates:
        # Selection resolves a request source, not an input or a hypothesis.
        # Read it before routing to a validator or an earlier workflow phase.
        return DecisionPlan(None, "selected capture context awaits detail reads", "normal", [],
                            "Decision planner guidance for this turn:\n"
                            "Selected request context is resolved. Read the known IDs with browser_capture_get "
                            "before choosing inputs/Candidates and the requested analysis or validator. "
                            "Do not let an earlier objective or unrelated Candidate replace this source.")
    
    # Whole-target: lập kế hoạch dựa trên trạng thái kiểm thử và các công việc còn lại.
    if context is not None and context.objective_mode == "whole_target":
        return build_whole_target_plan(skills, context)
    
    # Direct: ưu tiên lập kế hoạch theo các mục tiêu kiểm thử đã ghi nhận.
    if context is not None and context.objective_mode == "direct":
        goal_plan = _requested_goal_plan(context, skills)
        if goal_plan is not None:
            return goal_plan
        if context.requested_goals:
            return None
    # Phân tích nội dung yêu cầu để đề xuất Skill khi chưa có kế hoạch từ các nhánh trước.
    normalized = normalize(text)
    if is_purely_informational(normalized):
        return None

    # An explicit structured class is intent, not execution authority. Resolve
    # its stored candidate through the full runtime registry before using broad
    # prose keywords (e.g. an explanation of authorization) to select an expert.

    # Ưu tiên lớp Candidate được chỉ định; nếu không có thì đề xuất Skill dựa trên metadata.
    requested_classes = frozenset(normalize_candidate_class(value) for value in
        re.findall(r"\bcandidate_class\s*=\s*([a-zA-Z0-9_-]+)", text))
    planner_candidates = context.candidates if context else ()
    if requested_classes:
        planner_candidates = tuple(c for c in planner_candidates if c.candidate_class in requested_classes)
        if len(requested_classes) != 1 or not planner_candidates:
            return DecisionPlan(
                None, "explicit candidate class awaits structured workflow resolution",
                "high" if includes_any(normalized, HIGH_RISK_TERMS) else "normal", [],
                "Record the supplied hypothesis with workflow(action=record_candidate). "
                "Use its runtime validator resolution and current candidate ID for the next step. "
                "Do not select an unrelated expert from explanatory prose. "
                "This bookkeeping plan grants no generic admission or execution authority.",
            )
        recommended = None
    else:
        recommended = recommend_skill(normalized, skills, context)
    recommended_skill = next(
        (skill for skill in skills if recommended and skill.name == recommended["name"]),
        None,
    )
  
    # Xử lý Candidate đã chọn theo trạng thái hiện tại và hướng xác minh phù hợp.
    selected = select_candidate(
        text, planner_candidates, recommended,
        frozenset(recommended_skill.candidate_classes) if recommended_skill else frozenset(),
    )
    if selected is None and recommended is None and context is not None:
        awaiting = [item for item in planner_candidates if item.status == "deferred"
                    and context.validation_routes.get(item.id, ValidationRoute("unavailable")).kind == "generic"]
        if awaiting:
            selected = sorted(awaiting, key=lambda item: item.id)[0]
    if (selected is not None and context is not None
            and context.objective_mode == "candidate_validation"
            and selected.validation_action in {"preserve_result", "retry_declined"}):
        # A named Candidate selects context, not permission to reopen it.
        # Use the same current handoff as Runtime continuation guidance.
        preserved = selected.validation_action == "preserve_result"
        guidance = (
            "Preserve the terminal result. Finish pending coverage, finding persistence or authorized cleanup "
            "using the existing assessment; fresh validation requires an explicit retest or evidence revalidation."
            if preserved else
            "Further retry was declined for this result. Preserve its unresolved outcome and remaining obligations. "
            "Do not repeat unchanged retry recommendations; reconsider only with a useful revised strategy through existing gates."
        )
        return DecisionPlan(None, f"candidate {selected.id}: {selected.validation_action}", "normal", [],
                            "Decision planner guidance for this turn:\n" + guidance, selected.id)
    if selected is not None and context is not None and selected.id in context.validation_routes:
        route = context.validation_routes[selected.id]
        if route.kind != "expert":
            return _route_plan(selected, route)
        recommended = {"name": route.skill_name or "", "reason": f"candidate {selected.id} uses its unique expert"}
    if selected is not None and recommended is None:
        matching = [
            skill for skill in skills
            if not skill.disable_model_invocation
            and selected.candidate_class in skill.candidate_classes
        ]
        if len(matching) == 1:
            recommended = {
                "name": matching[0].name,
                "reason": f"candidate {selected.id} has class {selected.candidate_class}",
            }

    # Kiểm tra điều kiện và tạo DecisionPlan nếu phù hợp.
    risk = (
        "high"
        if includes_any(normalized, HIGH_RISK_TERMS)
        else "normal"
    )

    target_known = (not target.empty()) or has_host_like_text(text)

    if (
        recommended is None
        and risk == "normal"
        and not target_known
        and not includes_any(normalized, WORKFLOW_TERMS)
    ):
        return None

    checklist = build_checklist(
        recommended["name"] if recommended else None,
        target_known,
        risk,
    )

    if recommended:
        reason = recommended["reason"]
    else:
        reason = "no specialized intent detected with sufficient confidence"

    # Tạo và trả về DecisionPlan chứa Skill đề xuất, hướng dẫn và Candidate liên quan.
    return DecisionPlan(
        recommended_skill=recommended["name"] if recommended else None,
        reason=reason,
        risk=risk,
        checklist=checklist,
        guidance=render_guidance(
            recommended["name"] if recommended else None,
            reason,
            risk,
            checklist,
            selected,
            context.candidates if context else (),
        ),
        candidate_id=selected.id if selected else None,
    )


def source_frontier_guidance(context: PlannerContext) -> str:
    """One exact metadata reference; never select, fetch, or certify a source."""
    if (context.objective_mode != "whole_target" or not context.next_source_id
            or not context.next_source_selected):
        return ""
    if context.next_source_selected and context.next_source_disposition in {"partial", "blocked"}:
        return (
            f'\nSelected source {context.next_source_id} remains {context.next_source_disposition}. '
            f'Inspect workflow(action="get_source", discovery_source_id="{context.next_source_id}") '
            "for its recorded stop_reason, limitations and retained reference. Resolve the actual "
            "browser/operator/authorization or retrieval dependency before further source work; "
            "otherwise preserve it as unresolved. Do not retry scanners/probes or refetch the source "
            "while its blocker is unchanged. Partial processing needs a truthful supported disposition "
            "or explicit bounded stop under the existing policy; never invent completion. "
            "Continue manual review from visible content, HTTP content via read_discovery_source under current range permission, "
            "or an artifact readable under existing rights; "
            "automatic extraction is unavailable and historical provenance grants no read authority."
        )
    return (
        f"\nSelected unresolved source {context.next_source_id} still requires review. "
        "Reuse visible content, HTTP content via read_discovery_source under current range permission, "
        "or an artifact readable under existing rights; record each established "
        "field with record_input and optional source_attribution, then reconcile the inventory. "
        "Use get_source only for missing metadata. Explicitly set_source_disposition with an honest outcome "
        "or supported bounded stop; unavailable, truncated or dynamic portions remain limitations. "
        "Historical extraction records stay intact; automatic source extraction is no longer available. "
        "Do not create validation ownership, refetch or raise caps to recover unreadable bytes. "
        "Unselected retained sources are traceability, not a mandatory backlog."
    )


# Whole-target: đề xuất công việc ưu tiên đầu tiên phù hợp với trạng thái hiện tại.
def build_whole_target_plan(
    skills: List[Skill], context: PlannerContext
) -> DecisionPlan | None:
    """Recommend one bounded next step from current structured workflow state."""
    # Ưu tiên tiếp tục Candidate đang xác minh hoặc khôi phục công việc xác minh còn dang dở.
    active = next((c for c in context.candidates if c.status == "validating"), None)
    repair_id = active.id if active else next(iter(context.repair_candidate_ids), None)
    if repair_id:
        route = context.validation_routes.get(repair_id)
        return DecisionPlan(
            route.skill_name if route and route.kind == "expert" else None,
            "current attempt recovery precedes discovery", "normal", [],
            "Decision planner guidance for this turn:\n"
            f"Continue candidate {repair_id}; inspect workflow list for its owned Attempt, observations and recovery status. "
            "Load its validator playbook if needed. Save minimal proof, record_evidence, copy evidence.id (ev_...), "
            "then record_result with the honest outcome. Respect probing_stopped and the existing recovery budget. "
            "Do not start new discovery or borrow sources during this recovery.", candidate_id=repair_id,
        )
    if context.workflow_status in {"completed", "not_applicable"}:
        return None

    # Ưu tiên xử lý lần lượt các việc còn chờ: đồng bộ Coverage, lưu Finding và cleanup..
    if context.coverage_sync_candidate_ids:
        candidate_id = context.coverage_sync_candidate_ids[0]
        return DecisionPlan(
            recommended_skill=None,
            reason=f"coverage sync is pending for {candidate_id}",
            risk="normal",
            checklist=["Retry the structured coverage sync before continuing validation."],
            guidance=(
                "Decision planner guidance for this turn:\n"
                f"Active objective: whole-target assessment {context.objective_id}.\n"
                f"Next action: call workflow(action=sync_coverage, candidate_id={candidate_id})."
            ),
            candidate_id=candidate_id,
        )

    if context.pending_finding_candidate_ids:
        candidate_id = context.pending_finding_candidate_ids[0]
        return DecisionPlan(
            recommended_skill=None,
            reason=f"confirmed finding persistence is pending for {candidate_id}",
            risk="normal",
            checklist=[
                "Call confirm_finding with the recorded candidate and evidence; do not retest the target."
            ],
            guidance=(
                "Decision planner guidance for this turn:\n"
                f"Active objective: whole-target assessment {context.objective_id}.\n"
                f"Next action: persist the already-confirmed candidate {candidate_id} "
                "with confirm_finding. Use its existing registered evidence and do "
                "not repeat live validation."
            ),
            candidate_id=candidate_id,
        )

    if context.pending_cleanup_candidate_ids:
        candidate_id = context.pending_cleanup_candidate_ids[0]
        return DecisionPlan(
            recommended_skill=None,
            reason=f"mutation cleanup requires a fresh operator decision for {candidate_id}",
            risk="normal",
            checklist=[
                "Ask the operator about the exact cleanup action before attempting it.",
                "The original mutation approval does not authorize cleanup; keep the permission gate.",
                "Record cleanup as succeeded only after the cleanup action is verified.",
            ],
            guidance=(
                "Decision planner guidance for this turn:\n"
                f"Active objective: whole-target assessment {context.objective_id}.\n"
                f"Mutation cleanup is pending for {candidate_id}. Ask the operator to "
                "authorize the exact cleanup action, then obtain the normal per-action "
                "permission. Do not infer DELETE/rollback permission from a prior write; "
                "if authorization is declined or unavailable, record "
                "cleanup_state=requires-user-action and leave the objective blocked."
            ),
            candidate_id=candidate_id,
        )

    # Chọn Candidate đã đủ điều kiện để đề xuất xác minh lỗ hổng.
    ready = next(iter(sorted(
        (c for c in context.candidates if c.validation_ready is True and c.status in {"new", "queued"}),
        key=lambda c: ({"queued": 1, "new": 2}.get(c.status, 3),
                       {"high": 0, "medium": 1, "low": 2}.get(c.priority or "", 3), c.id),
    )), None) if not context.discovery_obligation_pending and not context.selected_pending_source_count else None
    if ready and not (context.phase_completion_readiness
                      and context.phase_completion_readiness.get("artifact_valid") is False):
        route = context.validation_routes.get(ready.id)
        if route and route.kind != "expert":
            return _route_plan(ready, route)
        validators = _validation_skills_for_class(skills, ready.candidate_class)
        if len(validators) == 1:
            name = validators[0].name
            return DecisionPlan(name, "canonical handoff and analyzed linked input admit validation", "normal", [],
                "Decision planner guidance for this turn:\n"
                + expert_attempt_preparation(name, ready.id)
                + " Other pending discovery/input obligations remain open; follow their existing contract.",
                candidate_id=ready.id)

    # Xử lý bước khám phá bổ sung của Candidate khi đáp ứng các điều kiện..
    discovery = next(iter(sorted((c for c in context.candidates if c.discovery_next_step),
                                 key=lambda c: ({"high": 0, "medium": 1, "low": 2}.get(c.priority or "", 3), c.id))), None)
    if (discovery and not context.pending_input_count
            and {"recon", "enumeration"} <= context.completed_phases
            and not context.discovery_obligation_pending and not context.selected_pending_source_count
            and not context.revalidation_candidate_ids
            and not any(_startable_validation(c, context) for c in context.candidates)
            and any(s.name == "web-input-analysis" and not s.disable_model_invocation for s in skills)):
        investigation = (
            f"Investigation returned tool result {discovery.discovery_attempt_ref}; reconcile its outcome through record_candidate. "
            "This step is investigated, not fresh work. Do not replay it. "
            if discovery.discovery_attempt_ref else
            "Choose a useful authorized investigation; preserve inferred versus observed context. "
        )
        return DecisionPlan("web-input-analysis", "candidate discovery outcome needs reconciliation" if discovery.discovery_attempt_ref
                            else "candidate request discovery remains actionable", "normal", [],
            "Decision planner guidance for this turn:\n"
            f"Candidate {discovery.id} has an explicit request-discovery step, independent of input triage. "
            "Load web-input-analysis and inspect its discovery_next_step in workflow list. "
            + investigation +
            "Update the step from new evidence or a meaningful hypothesis, or explicitly close it with the actual "
            "non-actionable/dependency reason. Do not repeat unchanged discovery or infer operator-only needs. "
            "An admitted independent candidate takes precedence.", candidate_id=discovery.id)

    # Chọn pha Recon, Enumeration hoặc Input Analysis cần thực hiện theo trạng thái Workflow.
    source_guidance = source_frontier_guidance(context)
    phase_skills = (
        ("recon", "recon"),
        ("enumeration", "web-enumeration"),
        ("input_analysis", "web-input-analysis"),
    )
    for phase, skill_name in phase_skills:
        if phase != context.structured_phase:
            continue
        if phase in context.completed_phases and not context.phase_completion_readiness:
            continue  # Late inputs do not reopen a historically completed phase.
        skill = next(
            (
                item for item in skills
                if item.name == skill_name and not item.disable_model_invocation
            ),
            None,
        )
        if skill is None:
            if phase in context.completed_phases:
                # An unavailable artifact-repair playbook cannot suppress
                # existing owned validation/recovery work. Runtime completion
                # still requires the missing canonical artifact.
                continue
            return None
        reason = f"whole-target objective {context.objective_id} requires {phase}"
        readiness = context.phase_completion_readiness
        completion_guidance = ""
        if (
            readiness is not None and readiness.get("ready") is True
            and readiness.get("phase") == phase
            and readiness.get("skill_name") == skill.name
        ):
            extra = (
                ", no_inputs_discovered=true"
                if readiness.get("no_inputs_discovered") else ""
            )
            completion_guidance = (
                "\nThe runtime phase gate is ready. Call "
                f"workflow(action=\"complete_skill\", skill_name=\"{skill.name}\", "
                f"artifact_ref=\"{readiness['artifact_ref']}\"{extra}). "
                "The workflow tool will validate the completion."
            )
        return DecisionPlan(
            recommended_skill=skill.name,
            reason=reason,
            risk="normal",
            checklist=[
                "Stay within the current target origin.",
                "Use the phase playbook and commit its bounded result with workflow.",
            ],
            guidance=(
                "Decision planner guidance for this turn:\n"
                f"Active objective: whole-target assessment {context.objective_id} "
                f"for {context.target_origin}.\n"
                f"Next bounded phase: {skill.name} ({phase}).\n"
                + (f'Load the current playbook with load_skill(name="{skill.name}") before phase work. '
                 if skill.name not in context.active_skills else "")
                + "Follow the skill playbook. Runtime structured state controls "
                "completion; this recommendation is guidance. Complete Recon and Enumeration through Workflow. "
                "For each Candidate, before opening a new validation attempt, analyze and link that exact input and write its canonical "
                "analysis handoff. Independent blocked inputs prevent global phase completion, not an admitted "
                "Candidate. Detection/markers and grounded Candidate recording remain allowed. Loading a skill "
                "or approval is not completion. "
                "If blocked by a prerequisite, do the missing work before retrying."
                + completion_guidance
                + ("\nPhase requirements: " + str({
                    "artifact_ref": readiness.get("artifact_ref"),
                    "artifact_valid": readiness.get("artifact_valid"),
                    "coverage": readiness.get("required_coverage"),
                    "reason": readiness.get("reason"),
                }) if readiness else "")
                + (source_guidance if not readiness or not readiness.get("ready") else "")
            ),
        )

    # Xử lý Candidate cần xác minh lại do bằng chứng bị thiếu hoặc không còn hợp lệ..
    if context.revalidation_candidate_ids and any(
        c.id == context.revalidation_candidate_ids[0] and c.validation_ready is not False
        for c in context.candidates
    ):
        candidate_id = context.revalidation_candidate_ids[0]
        candidate = next(
            (item for item in context.candidates if item.id == candidate_id), None
        )
        if candidate is None:
            return _unresolved_validator_plan(
                candidate_id, "unknown", 0, revalidation=True,
            )
        if candidate.id in context.validation_routes and context.validation_routes[candidate.id].kind != "expert":
            return _route_plan(candidate, context.validation_routes[candidate.id], revalidation=True)
        matching = _validation_skills_for_class(skills, candidate.candidate_class)
        if len(matching) != 1:
            return _unresolved_validator_plan(
                candidate_id, candidate.candidate_class, len(matching),
                revalidation=True,
            )
        validator = matching[0]
        return DecisionPlan(
            recommended_skill=validator.name,
            reason=f"registered evidence for {candidate_id} is missing or no longer resolvable",
            risk="normal",
            checklist=[
                "Revalidate only this existing candidate because its registered proof is unavailable.",
                "Save fresh redacted proof and record the updated result before reporting it.",
            ],
            guidance=(
                "Decision planner guidance for this turn:\n"
                f"Active objective: whole-target assessment {context.objective_id}.\n"
                f"Revalidate candidate {candidate_id} only to replace missing or invalid proof. "
                "This is evidence repair, not a general retest; keep the original scope and "
                "the skill's authorization and stop conditions."
                + " " + expert_attempt_preparation(validator.name, candidate_id)
            ),
            candidate_id=candidate_id,
        )

    
    # Ưu tiên xử lý nguồn khám phá còn tồn đọng trước khi chọn công việc tiếp theo.
    if context.discovery_obligation_pending or context.selected_pending_source_count:
        if context.next_source_selected and source_guidance:
            guidance = source_guidance
        else:
            guidance = (
                "\nSelected discovery obligations remain unresolved. Inspect workflow list for the "
                "recorded source or restore limitation and resolve that dependency first. "
                "Do not retry scanners/probes or infer completion while the blocker is unchanged."
            )
        return DecisionPlan(None, "selected discovery obligations require resolution", "normal", [],
                            "Decision planner guidance for this turn:" + guidance)
    
    if context.pending_input_count > 0:
        skill = next(
            (
                item for item in skills
                if item.name == "web-input-analysis"
                and not item.disable_model_invocation
            ),
            None,
        )
        if skill is not None:
            return DecisionPlan(
                recommended_skill=skill.name,
                reason=f"{context.pending_input_count} discovered inputs remain pending analysis",
                risk="normal",
                checklist=["Close each discovered input with a structured disposition."],
                guidance=(
                    "Decision planner guidance for this turn:\n"
                    f"Active objective: whole-target assessment {context.objective_id}.\n"
                    f"Next bounded phase: {skill.name}; "
                    f"{context.pending_input_count} inputs remain pending.\n"
                    "Record candidates and input dispositions through workflow."
                ),
            )

    if context.next_source_id and source_guidance:
        return DecisionPlan(
            recommended_skill="web-enumeration" if any(s.name == "web-enumeration" for s in skills) else None,
            reason="pending discovery frontier requires an explicit disposition",
            risk="normal", checklist=["Inspect the exact admitted source; preserve limitations and bounded stops."],
            guidance="Decision planner guidance for this turn:" + source_guidance,
        )

    # Xem mục tiêu người dùng, sau đó lựa chọn các Candidate còn có thể xử lý.
    goal_plan = _requested_goal_plan(context, skills, whole_target=True)
    if goal_plan is not None:
        return goal_plan

    actionable = [
        candidate for candidate in context.candidates
        if candidate.validation_ready is not False and (candidate.status in {"new", "queued", "validating"}
        or candidate.status == "deferred" and (
            candidate.generic_startable is True or _startable_validation(candidate, context))
        or candidate.id in context.revalidation_candidate_ids)
    ]
    actionable.sort(
        key=lambda item: (
            (
                -1 if item.id in context.revalidation_candidate_ids
                else {"validating": 0, "queued": 1, "new": 2}.get(item.status, 3)
            ),
            {"high": 0, "medium": 1, "low": 2}.get(item.priority or "", 3),
            item.id,
        )
    )
    for candidate in actionable:
        if candidate.id in context.validation_routes and context.validation_routes[candidate.id].kind != "expert":
            return _route_plan(candidate, context.validation_routes[candidate.id])
        matching = _validation_skills_for_class(skills, candidate.candidate_class)
        if len(matching) != 1:
            return _unresolved_validator_plan(
                candidate.id, candidate.candidate_class, len(matching),
                revalidation=candidate.id in context.revalidation_candidate_ids,
            )
        validator = matching[0]
        return DecisionPlan(
            recommended_skill=validator.name,
            reason=(
                f"candidate {candidate.id} evidence needs revalidation"
                if candidate.id in context.revalidation_candidate_ids
                else f"candidate {candidate.id} is eligible for optional retry consideration"
                if candidate.latest_outcome == "insufficient-evidence"
                else f"candidate {candidate.id} remains actionable in this objective"
            ),
            risk="normal",
            checklist=[
                "Validate only this scoped candidate using its skill contract.",
                "Record the result and required evidence through workflow.",
            ],
            guidance=(
                "Decision planner guidance for this turn:\n"
                f"Active objective: whole-target assessment {context.objective_id}.\n"
                f"Next candidate: {candidate.id} ({candidate.candidate_class}) via "
                f"{validator.name}.\n"
                "Respect the validator's authorization and evidence gates."
                + _retry_context(candidate)
                + " " + expert_attempt_preparation(validator.name, candidate.id)
            ),
            candidate_id=candidate.id,
        )


    # Xử lý trạng thái còn lại: nêu trở ngại, hướng dẫn công việc chung hoặc không tạo kế hoạch.
    if context.workflow_status == "blocked":
        for candidate in sorted(context.candidates, key=lambda item: item.id):
            route = context.validation_routes.get(candidate.id)
            if route is not None and route.kind == "generic":
                return _route_plan(candidate, route, revalidation=True)
        return None

    if context.workflow_status == "actionable":
        return DecisionPlan(
            recommended_skill=None,
            reason="runtime reports actionable work without a specialized recommendation",
            risk="normal",
            checklist=[],
            guidance=(
                "Decision planner guidance for this turn:\n"
                f"Active objective: whole-target assessment {context.objective_id}.\n"
                "Use workflow list and current structured state to select remaining "
                "runtime-known work. Runtime gates remain authoritative."
            ),
        )
    return None


# Duyệt mục tiêu theo thứ tự người dùng, xét những mục tiêu còn cần xử lý trong Direct hoặc Whole-target.
def _requested_goal_plan(
    context: PlannerContext,
    skills: List[Skill],
    *,
    whole_target: bool = False,
) -> DecisionPlan | None:
    """Choose the first open user goal in request order."""
    if not context.requested_goals:
        return None
    for goal in context.requested_goals:
        # Whole-target goals can stay open for cleanup after terminal validation.
        # Their runtime handoff must not fall back to another validation run.
        candidates = [
            item for item in context.candidates
            if item.id in goal.candidate_ids
            and (not whole_target or (item.validation_action != "preserve_result"
                                      and item.validation_ready is not False))
        ]
        if goal.status not in {"pending", "in_progress"}:
            if not whole_target or goal.status not in {"blocked", "deferred"}:
                continue
            candidates = [item for item in candidates if _startable_validation(item, context)]
            if not candidates:
                continue
        # Với Direct, ưu tiên hoàn tất Coverage, Finding hoặc cleanup còn tồn của Candidate.
        if not whole_target and context.objective_mode == "direct":
            # Only the controller's current evaluator can distinguish a
            # completed sibling from one awaiting local persistence/cleanup.
            candidates = [item for item in candidates if item.validation_complete is not True]
            for item in candidates:
                action = item.completion_action
                if action not in {"coverage", "finding", "cleanup"}:
                    continue
                guidance = {
                    "coverage": f"Call workflow(action=sync_coverage, candidate_id={item.id}) using the recorded result.",
                    "finding": f"Call confirm_finding for candidate {item.id} using its existing accepted result and evidence.",
                    "cleanup": (f"Cleanup is pending for {item.id}. Obtain the operator's intent for the exact cleanup "
                                "action and normal per-action permission before attempting it. Record success only "
                                "with owned cleanup/readback evidence; otherwise leave requires-user-action."),
                }[action]
                return DecisionPlan(
                    None, f"candidate {item.id} has pending {action}", "normal",
                    ["Finish only this recorded obligation; do not retest completed candidates."],
                    "Decision planner guidance for this turn:\n" + guidance
                    + " Do not repeat validation probes. Scope, ownership and tool admission still apply.",
                    candidate_id=item.id,
                )
            candidates = [item for item in candidates if item.completion_action != "operator"]
            if goal.candidate_ids and not candidates:
                continue
        # Có Candidate: chọn đối tượng phù hợp và xác định Skill hoặc hướng xác minh.
        if candidates:
            candidate = next(
                (item for item in candidates if item.status in {"new", "queued", "validating"}
                 or whole_target and _startable_validation(item, context)
                 or item.id in context.revalidation_candidate_ids),
                None,
            )
            if candidate is None and goal.status == "in_progress":
                candidate = next((item for item in candidates if item.status == "validated"), None)
            if (candidate is None and context.objective_mode == "candidate_validation"):
                candidate = next(iter(candidates), None)
            if candidate is None:
                continue
            route = context.validation_routes.get(candidate.id)
            if route is not None and route.kind != "expert":
                return _route_plan(candidate, route, revalidation=candidate.id in context.revalidation_candidate_ids)
            matching = _validation_skills_for_class(skills, candidate.candidate_class)
            if len(matching) != 1:
                return _unresolved_validator_plan(
                    candidate.id, candidate.candidate_class, len(matching),
                    revalidation=candidate.id in context.revalidation_candidate_ids,
                )
            validator = matching[0]
            return DecisionPlan(
                recommended_skill=validator.name,
                reason=f"requested goal {goal.candidate_class} is next in user order",
                risk="normal",
                checklist=[
                    "Validate only this objective-scoped candidate using its skill contract.",
                    "Record a valid result and required evidence through workflow.",
                ],
                guidance=(
                    "Decision planner guidance for this turn:\n"
                    f"Next requested goal: {goal.candidate_class}; candidate {candidate.id}.\n"
                    f"Use {validator.name} and follow its authorization and evidence gates."
                    + _retry_context(candidate)
                    + " " + expert_attempt_preparation(validator.name, candidate.id)
                ),
                candidate_id=candidate.id,
            )

        # Chưa có Candidate phù hợp: hướng dẫn xử lý theo chế độ và ngữ cảnh hiện có.
        route = context.goal_validation_routes.get(goal.candidate_class)
        if whole_target:
            if goal.review_ready and goal.review_artifact_ref:
                return DecisionPlan(
                    recommended_skill=None,
                    reason=f"requested goal {goal.candidate_class} has no candidate after input analysis",
                    risk="normal",
                    checklist=["Record only the workflow disposition; do not call this class validated."],
                    guidance=(
                        "Decision planner guidance for this turn:\n"
                        f"Requested goal {goal.candidate_class} has no objective-scoped candidate. "
                        "Input analysis and input dispositions are complete. Call "
                        f"workflow(action=review_no_candidate, goal_id={goal.id}, "
                        f"artifact_ref={goal.review_artifact_ref!r}). This records a workflow "
                        "disposition only; class-specific validation was not performed."
                    ),
                )
            continue

        if route is not None and route.kind in {"ambiguous", "unavailable"}:
            continue
        skill_name = route.skill_name if route is not None and route.kind == "expert" else None
        return DecisionPlan(
            recommended_skill=skill_name,
            reason=f"requested goal {goal.candidate_class} is next in user order",
            risk="normal",
            checklist=[
                "Use only endpoint or request context the operator supplied or already recorded.",
                "If no bounded candidate context exists, ask for it; do not broaden into discovery.",
            ],
            guidance=(
                "Decision planner guidance for this turn:\n"
                f"Next requested goal: {goal.candidate_class}. No matching candidate is linked.\n"
                "Use directly supplied endpoint/request context to record an objective-owned "
                "candidate before validation. Do not scan broadly to invent a candidate. "
                "If bounded context is missing, ask the operator for an endpoint or candidate."
            ),
        )
    return None


def _startable_validation(candidate: PlannerCandidate, context: PlannerContext) -> bool:
    """Use the runtime handoff; budget or status alone cannot allow recovery."""
    route = context.validation_routes.get(candidate.id)
    return bool(candidate.validation_action == "start_validation"
                and not (candidate.retry_decision and candidate.retry_decision['decision'] == 'decline')
                and route is not None
                and (route.kind == "expert" or route.kind == "generic" and candidate.generic_startable is True))


def _retry_context(candidate: PlannerCandidate) -> str:
    if candidate.latest_outcome != 'insufficient-evidence':
        return ''
    return (f" Previous outcome: {candidate.latest_outcome}; evidence references: {candidate.evidence_count}; "
            f"unresolved reason: {candidate.deferred_reason or 'not recorded'}; "
            f"retry disposition: {candidate.retry_decision or 'not recorded'}. "
            "Retry is optional and is not running. Decide whether existing observations support a useful revised strategy. "
            "If so, explain it and start_validation through existing gates; otherwise call "
            f"workflow(action=record_retry_decision, candidate_id={candidate.id}, "
            'retry_decision={"decision":"decline","reason":"<evidence-grounded reason>"}). '
            "No new HTTP or external event is required to make this decision. A recorded decline may be reconsidered "
            "with a revised strategy; it does not complete validation or remove cleanup obligations.")


# Tạo hướng dẫn xác minh dự phòng có giới hạn hoặc giữ trạng thái chưa thể xử lý theo route.
def _route_plan(candidate: PlannerCandidate, route: ValidationRoute, *, revalidation=False) -> DecisionPlan:
    startable = candidate.generic_startable if candidate.generic_startable is not None else (
        candidate.status in {"new", "queued", "validating"} and candidate.latest_outcome is None
    )
    ready = route.kind == "generic" and startable and not revalidation
    if ready:
        guidance = (
            f"Candidate {candidate.id}: generic bounded validation. "
            f"Call workflow(action=start_validation, candidate_id={candidate.id}, probe=<concrete proposal>); do not load or complete a skill. "
            "Use native http with phase=validation, max_redirects=0 on only the baseline and named input. "
            "Use only concrete baseline/comparison values with matching controller-verified endpoint/action context. "
            "A class name, captured request or model safety claim never establishes execution authority. "
            "Keep baseline/auth context and current origin. GET alone does not establish absence of server effects. "
            "Only http, workflow, file_write for the candidate proof.md, ask_user, permissions_status and confirm_finding are available. "
            "Register immutable evidence and record_result with skill_name=generic-bounded-validation. "
            "Both terminal outcomes require admissible primary evidence and explicitly declared bounded criteria. "
            "Agent interprets evidence; runtime checks ownership, integrity and execution completeness. "
            "Without declared criteria or primary sources, record insufficient-evidence and identify what is missing. "
            "Covered YOLO actions need no extra ask_user permission question or scope restatement. "
            "Blocked/denied/unavailable actions stop without repeated approval questions; native scheduling handles rate/concurrency. "
            "Ask only for genuinely missing endpoint/input, credentials/OTP or intent; reuse valid session answers."
        )
        reason = f"candidate {candidate.id} admitted for generic bounded validation"
    else:
        reason = route.reason or candidate.deferred_reason or "generic work unresolved; missing evidence or explicit retest required"
        guidance = (f"Candidate {candidate.id} remains unresolved: {reason}. "
                    "Retain evidence, keep the unresolved outcome and identify missing evidence or context. "
                    "Do not restart/probe or repeat permission/review questions while the blocker is unchanged. "
                    "Do not report the objective completed.")
    return DecisionPlan(None, reason, "normal", [], guidance, candidate.id)


def _validation_skills_for_class(
    skills: List[Skill], candidate_class: str,
) -> list[Skill]:
    canonical = normalize_candidate_class(candidate_class)
    return [
        skill for skill in skills
        if skill.stage == "validation"
        and not skill.disable_model_invocation
        and canonical in {
            normalize_candidate_class(item)
            for item in skill.candidate_classes
        }
    ]

# Không chọn được Skill xác minh duy nhất cho Candidate: tạo hướng dẫn báo trở ngại.
def _unresolved_validator_plan(
    candidate_id: str,
    candidate_class: str,
    match_count: int,
    *,
    revalidation: bool,
) -> DecisionPlan:
    resolution = "no enabled validator" if match_count == 0 else "ambiguous validator mapping"
    action = "revalidation" if revalidation else "validation"
    return DecisionPlan(
        recommended_skill=None,
        reason=(
            f"candidate {candidate_id} has {resolution} for class "
            f"{candidate_class}; {action} remains unresolved"
        ),
        risk="normal",
        checklist=[
            "Do not choose a validator by order or infer support from a similar class.",
            "Resolve the skill registry mapping before continuing this candidate.",
        ],
        guidance=(
            "Decision planner guidance for this turn:\n"
            f"Candidate {candidate_id} ({candidate_class}) has {resolution}. "
            "Do not validate it with an arbitrary skill or skip it as complete; "
            "leave the candidate unresolved and report the registry mismatch."
        ),
        candidate_id=candidate_id,
    )


# Ưu tiên Candidate được chỉ định; nếu không có thì chọn theo trạng thái và độ ưu tiên.
def select_candidate(
    user_text: str,
    candidates: tuple[PlannerCandidate, ...],
    recommended: SkillRecommendation | None,
    recommended_classes: frozenset[str] = frozenset(),
) -> PlannerCandidate | None:
    if not candidates:
        return None
    explicitly_named = [item for item in candidates if item.id in user_text]
    if explicitly_named:
        return sorted(explicitly_named, key=lambda item: item.id)[0]
    actionable = [item for item in candidates if item.status in {"new", "queued", "validating"}]
    if recommended:
        matched = [item for item in actionable if item.candidate_class in recommended_classes]
        if matched:
            actionable = matched
        else:
            return None
    if not actionable:
        return None
    status_order = {"validating": 0, "queued": 1, "new": 2}
    priority_order = {"high": 0, "medium": 1, "low": 2}
    return min(
        actionable,
        key=lambda item: (
            status_order.get(item.status, 3),
            priority_order.get(item.priority or "", 3),
            -item.evidence_count,
            item.id,
        ),
    )


# Chấm điểm các Skill và chỉ đề xuất khi có đủ cơ sở lựa chọn.
def recommend_skill(
    normalized: str,
    skills: List[Skill],
    context: PlannerContext | None = None,
) -> Optional[SkillRecommendation]:
    if is_purely_informational(normalized):
        return None

    scores = detect_intent(normalized, skills, context)
    best = confidence_check(scores)

    if best is None:
        return None

    top_hits = ", ".join(best["hits"][:4])

    return {
        "name": best["skill_name"],
        "reason": f"matched {best['skill_name']} signals: {top_hits}",
    }


def is_purely_informational(normalized: str) -> bool:
    """Return true for explanation requests with no testing action.

    Candidate and skill names remain metadata-driven.  This only classifies
    the requested mode of work, so future vulnerability classes need no
    planner changes.
    """
    informational = any(pattern.search(normalized) for pattern in INFORMATIONAL_PATTERNS)
    operational = any(
        contains_keyword(normalized, term)
        for term in OPERATIONAL_ACTION_TERMS
    )
    return informational and not operational


# Đối chiếu yêu cầu với metadata và trạng thái để tính điểm phù hợp cho từng Skill.
def detect_intent(
    normalized: str,
    skills: List[Skill],
    context: PlannerContext | None = None,
) -> List[IntentScore]:
    # Chuẩn bị trạng thái Skill và Candidate hiện có để phục vụ tính điểm.
    planner_context = context or PlannerContext()
    completed_or_active_skills = {
        normalize_metadata_skill_name(name)
        for name in (
            planner_context.active_skills
            | planner_context.completed_skills
        )
    }
    contextual_classes = {
        normalize_candidate_class(name)
        for name in planner_context.candidate_classes
    }
    # Xác định từ khóa mạnh đã khớp để hạn chế nhầm lẫn giữa các Skill
    matched_strong_triggers = [
        (candidate.name, trigger)
        for candidate in skills
        if not candidate.disable_model_invocation
        for trigger in candidate.triggers.strong
        if contains_keyword(normalized, trigger)
    ]
    scores: list[IntentScore] = []

    for skill in skills:
        if skill.disable_model_invocation:
            continue

        shadowing_phrases = [
            trigger
            for skill_name, trigger in matched_strong_triggers
            if skill_name != skill.name
        ]
        # Đối chiếu tên Skill, loại Candidate, từ khóa và các tín hiệu ngữ cảnh.
        explicit_skill_hits = (
            [skill.name]
            if contains_unshadowed_keyword(
                normalized,
                skill.name,
                shadowing_phrases,
            )
            else []
        )

        candidate_hits = matching_candidate_classes(
            normalized,
            skill.candidate_classes,
            shadowing_phrases=shadowing_phrases,
        )
        # A canonical candidate class and any of its unambiguous aliases are
        # equally explicit references.  Avoid counting the canonical form a
        # second time merely because it is also the skill name.
        if candidate_hits and normalize_candidate_class(skill.name) in candidate_hits:
            explicit_skill_hits = []
        contextual_candidate_hits = sorted(
            set(skill.candidate_classes) & contextual_classes
        )

        strong_hits = matching_keywords(
            normalized,
            skill.triggers.strong,
            shadowing_phrases=shadowing_phrases,
        )
        weak_hits = matching_keywords(
            normalized,
            skill.triggers.weak,
        )

        if candidate_hits:
            explicit_candidate_terms = {
                normalize(term)
                for candidate_class in candidate_hits
                for term in candidate_class_terms(candidate_class)
            }

            def duplicates_explicit_candidate(hit: str) -> bool:
                normalized_hit = normalize(hit)
                return any(
                    normalized_hit == term or normalized_hit in term.split()
                    for term in explicit_candidate_terms
                )

            strong_hits = [
                hit for hit in strong_hits if not duplicates_explicit_candidate(hit)
            ]
            weak_hits = [
                hit for hit in weak_hits if not duplicates_explicit_candidate(hit)
            ]

        generic_strong_hits = [
            hit
            for hit in strong_hits
            if normalize(hit) in GENERIC_TRIGGER_TERMS
        ]
        strong_hits = [
            hit
            for hit in strong_hits
            if normalize(hit) not in GENERIC_TRIGGER_TERMS
        ]
        weak_hits.extend(generic_strong_hits)

        stage_hits = (
            [skill.stage]
            if skill.stage is not None
            and contains_keyword(normalized, skill.stage)
            else []
        )

        primary_signal = bool(
            explicit_skill_hits
            or candidate_hits
            or contextual_candidate_hits
            or strong_hits
            or weak_hits
            or stage_hits
        )
        prerequisite_hits = (
            sorted(set(skill.requires) & completed_or_active_skills)
            if primary_signal
            else []
        )
        # Tính điểm theo trọng số và đếm số tín hiệu mạnh của Skill.
        score = (
            (len(explicit_skill_hits) + len(candidate_hits))
            * EXPLICIT_SKILL_WEIGHT
            + len(contextual_candidate_hits) * CANDIDATE_CLASS_WEIGHT
            + len(strong_hits) * STRONG_KEYWORD_WEIGHT
            + len(weak_hits) * WEAK_KEYWORD_WEIGHT
            + len(prerequisite_hits) * PREREQUISITE_WEIGHT
            + len(stage_hits) * STAGE_WEIGHT
        )
        strong_count = (
            len(explicit_skill_hits)
            + len(candidate_hits)
            + len(contextual_candidate_hits)
            + len(strong_hits)
        )

        if score == 0:
            continue

        # Lưu điểm và các tín hiệu đã khớp để phục vụ lựa chọn Skill   
        hits = (
            [f"skill:{hit}" for hit in explicit_skill_hits]
            + [f"candidate:{hit}" for hit in candidate_hits]
            + [f"context-candidate:{hit}" for hit in contextual_candidate_hits]
            + strong_hits
            + weak_hits
            + [f"stage:{hit}" for hit in stage_hits]
            + [f"requires:{hit}" for hit in prerequisite_hits]
        )
        scores.append(
            {
                "skill_name": skill.name,
                "score": score,
                "strong_count": strong_count,
                "explicit_count": len(explicit_skill_hits) + len(candidate_hits),
                "candidate_count": (
                    len(candidate_hits) + len(contextual_candidate_hits)
                ),
                "prerequisite_count": len(prerequisite_hits),
                "hits": sorted(set(hits)),
            },
        )

    return scores


# Chọn Skill đủ điểm và có tín hiệu mạnh; không chọn nếu các tiêu chí vẫn bằng nhau.
def confidence_check(scores: List[IntentScore]) -> Optional[IntentScore]:
    # Lọc các Skill có đủ điểm và có ít nhất một tín hiệu mạnh..
    candidates = [
        score
        for score in scores
        if score["strong_count"] > 0
        and score["score"] >= MIN_RECOMMEND_SCORE
    ]

    if not candidates:
        return None

    # Sắp xếp các Skill theo mức độ phù hợp, ưu tiên Skill có điểm cao hơn..
    ordered = sorted(
        candidates,
        key=lambda item: (
            -item["score"],
            -item["strong_count"],
            -item["explicit_count"],
            -item["candidate_count"],
            -item["prerequisite_count"],
            item["skill_name"],
        ),
    )

    # Kiểm tra có nhiều Skill cùng đứng đầu hay không.
    best = ordered[0]
    semantic_rank = (
        best["score"],
        best["strong_count"],
        best["explicit_count"],
        best["candidate_count"],
        best["prerequisite_count"],
    )
    tied = [
        candidate
        for candidate in ordered
        if (
            candidate["score"],
            candidate["strong_count"],
            candidate["explicit_count"],
            candidate["candidate_count"],
            candidate["prerequisite_count"],
        ) == semantic_rank
    ]

    if len(tied) > 1:
        return None

    return best


def matching_candidate_classes(
    normalized: str,
    candidate_classes: List[str],
    *,
    shadowing_phrases: List[str] | None = None,
) -> List[str]:
    hits: list[str] = []
    shadows = shadowing_phrases or []

    for candidate_class in candidate_classes:
        terms = candidate_class_terms(candidate_class)
        if any(
            contains_unshadowed_keyword(normalized, term, shadows)
            for term in terms
        ):
            hits.append(candidate_class)

    return hits


def candidate_class_terms(candidate_class: str) -> set[str]:
    return {
        candidate_class,
        *(
            alias
            for alias, canonical in CANDIDATE_CLASS_ALIASES.items()
            if canonical == candidate_class
        ),
    }


def normalize_metadata_skill_name(name: str) -> str:
    return re.sub(r"[\s_]+", "-", name.strip().lower())


def matching_keywords(
    normalized: str,
    keywords: List[str],
    *,
    shadowing_phrases: List[str] | None = None,
) -> List[str]:
    shadows = shadowing_phrases or []
    return [
        keyword
        for keyword in keywords
        if contains_unshadowed_keyword(normalized, keyword, shadows)
    ]


def contains_keyword(normalized: str, keyword: str) -> bool:
    return bool(keyword_spans(normalized, keyword))


def keyword_spans(normalized: str, keyword: str) -> list[tuple[int, int]]:
    normalized_keyword = normalize(keyword)
    pattern = (
        r"(?<!\w)"
        + re.escape(normalized_keyword)
        + r"(?!\w)"
    )

    return [match.span() for match in re.finditer(pattern, normalized)]


def contains_unshadowed_keyword(
    normalized: str,
    keyword: str,
    shadowing_phrases: List[str],
) -> bool:
    """Return true when a keyword has an occurrence outside longer phrases.

    Normalization intentionally treats hyphens and spaces alike.  Without an
    occurrence-aware specificity check, a canonical class such as
    ``access-control`` can therefore steal a match from the more specific
    ``access-control-allow-origin`` trigger.  Preserve explicit standalone
    mentions while suppressing only occurrences fully contained by a longer
    phrase that actually matched the same input.
    """
    keyword_matches = keyword_spans(normalized, keyword)
    if not keyword_matches:
        return False

    normalized_keyword = normalize(keyword)
    shadow_spans = [
        span
        for phrase in shadowing_phrases
        if normalize(phrase) != normalized_keyword
        for span in keyword_spans(normalized, phrase)
    ]
    return any(
        not any(
            shadow_start <= start and end <= shadow_end
            for shadow_start, shadow_end in shadow_spans
        )
        for start, end in keyword_matches
    )


def build_checklist(
    skill_name: Optional[str],
    target_known: bool,
    risk: str,
) -> List[str]:
    out = []

    if not target_known:
        out.append(
            "clarify the exact in-scope target before active testing"
        )

    if skill_name:
        out.append(
            f"load the {skill_name} skill before running other tools"
        )
    else:
        out.append(
            "choose the narrowest applicable workflow before acting"
        )

    out.append(
        "use exact contextual coverage to avoid repeating variants; aggregate rows do not prove siblings tested"
    )

    out.append(
        "verify with reproducible evidence before confirming a finding"
    )

    if risk == "high":
        out.append(
            "ask before scanner-like, destructive, or high-volume actions"
        )

    return out


# Tạo văn bản định hướng từ Skill đề xuất, Candidate và các nội dung cần lưu ý.
def render_guidance(
    skill_name: Optional[str],
    reason: str,
    risk: str,
    checklist: List[str],
    candidate: PlannerCandidate | None = None,
    candidates: tuple[PlannerCandidate, ...] = (),
) -> str:
    if skill_name:
        skill_line = (
            f"Recommended skill: {skill_name} ({reason})."
        )
    else:
        skill_line = (
            f"Recommended skill: none ({reason})."
        )

    lines = [
        "Decision planner guidance for this turn:",
        f"- {skill_line}",
        f"- Risk level: {risk}.",
        "- If the recommended skill is present and not already active, call load_skill before other tools.",
        "- If scope, authorization, credentials, or testing depth is ambiguous, ask one concise question before active testing.",
        "- Use coverage(action='untested') with exact canonical context; unspecified tuples and summaries do not close sibling variants. Workflow results determine completion and sync coverage.",
        "- Call confirm_finding only for a workflow Candidate whose latest result is confirmed and whose registered evidence remains valid; observed_impact states what that evidence demonstrates and potential_impact keeps untested consequences conditional.",
        "- Checklist:",
    ]

    if candidate is not None:
        lines.insert(1, (
            f"- Candidate to consider: {candidate.id}, class={candidate.candidate_class}, "
            f"status={candidate.status}, priority={candidate.priority or 'unspecified'}, "
            f"endpoint={candidate.endpoint or 'unspecified'}, "
            f"latest={candidate.latest_outcome or 'none'}, "
            f"blocker={candidate.deferred_reason or 'none'}, "
            f"evidence_refs={candidate.evidence_count}, "
            f"coverage_sync={candidate.coverage_synced}. "
            "This is guidance, not dispatch."
        ))
        if skill_name is None:
            lines.insert(2, "- No enabled validator matches this candidate; keep it deferred or choose a justified manual path.")
        elif skill_name not in {"recon", "web-enumeration", "web-input-analysis"}:
            if candidate.status == "validating":
                lines.insert(2, "- Resume the owned active attempt with its immutable declaration and recovery budget; do not open a replacement.")
            else:
                lines.insert(2, "- " + expert_attempt_preparation(skill_name, candidate.id))
    elif candidates:
        blocked = [item for item in candidates if item.status == "deferred"]
        if blocked:
            reasons = "; ".join(
                f"{item.id}: {item.latest_outcome or 'deferred'}"
                f" ({item.deferred_reason or 'condition not recorded'})"
                for item in sorted(blocked, key=lambda item: item.id)[:3]
            )
            lines.insert(1, f"- No actionable candidate; revisit only if a blocker changes: {reasons}.")
        else:
            lines.insert(1, "- No actionable candidate; gather a targeted endpoint/input inventory or stop if scope is complete.")
    else:
        lines.insert(1, "- No structured candidate is available; use a concrete direct request or gather a targeted inventory.")

    lines.extend(
        f"  - {item}"
        for item in checklist
    )

    return "\n".join(lines)


def normalize(s: str) -> str:
    return re.sub(
        r"\s+",
        " ",
        s.lower().replace("_", " ").replace("-", " "),
    ).strip()


def includes_any(s: str, needles: List[str]) -> bool:
    return any(
        needle in s
        for needle in needles
    )


def has_host_like_text(s: str) -> bool:
    if re.search(r"https?://[^\s]+", s, re.I):
        return True

    for match in _HOST_TOKEN_RE.finditer(s):
        candidate = match.group(0)

        try:
            return ipaddress.ip_address(candidate).version == 4
        except ValueError:
            pass

        labels = candidate.split(".")

        if (
            labels[-1].lower() in _FILE_SUFFIXES
            or all(label.isdecimal() for label in labels)
        ):
            continue

        if all(_HOST_LABEL_RE.fullmatch(label) for label in labels):
            return True

    return False
