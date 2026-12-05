# Tham chiếu gọn tới các bản lưu bằng chứng xác minh cục bộ.

from __future__ import annotations

from src.async_io import run_sync, check_worker
from typing import Callable

import hashlib
import os
import re
import stat
from contextlib import nullcontext
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from src.redaction.redact import apply_evidence as redact
from src.tools.execution.sensitive import is_sensitive_path
from src.permission.permission import Prompter, UserControlledRefusal
from src.workflow.evidence.errors import EvidenceSubmissionError
from src.workflow.evidence.source import EvidenceSource

MAX_EVIDENCE_BYTES = 2_000_000

# Kiểm tra trạng thái có thể dùng lại checksum khi dấu stat chưa đổi.
# Đây không phải cache quyền và không được lưu vào phiên.
_verified_sensitive: dict[tuple[str, str], tuple[int, int, int, int]] = {}


def check_proof_references(content: bytes, candidate_id: str, parents: list[str]) -> None:
    # Đối chiếu khai báo nguồn tường minh trong mục Candidate xác định được của tài liệu Markdown.
    # Đây là kiểm tra hợp đồng nguồn hẹp, không xác minh toàn bộ lập luận trong proof.
    # Bỏ ví dụ trong mã/trích dẫn; tài liệu mơ hồ hoặc nhị phân dùng trích dẫn có cấu trúc.
    try:
        lines = content.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return
    active: list[tuple[int, str]] = []
    fence = None
    quoted = False
    for position, line in enumerate(lines):
        if line.lstrip().startswith(">"):
            quoted = True
            continue
        if quoted and line.strip() and not re.match(r"^ {0,3}(?:#{1,6}\s|[-*+]\s|`{3,}|~{3,})", line):
            continue  # Đoạn ví dụ được trích có thể tiếp tục ở dòng không có dấu >.
        quoted = False
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if fence:
            if (marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence)
                    and not line[marker.end():].strip()):
                fence = None
            continue
        if marker:
            fence = marker[1]
            continue
        if line.startswith(("    ", "\t")):
            continue
        active.append((position, line))

    metadata = re.compile(r"^ {0,3}(?:-\s+)?(?:\*\*)?candidate_id:(?:\*\*)?\s+`?([^\s`]+)`?\s*$")
    headings = []
    entries = []
    for position, line in active:
        heading = re.match(r"^ {0,3}(#{1,6})\s+(.+?)\s*#*\s*$", line)
        if heading:
            level = len(heading[1])
            while headings and headings[-1][1] >= level:
                headings.pop()
            headings.append((position, level, heading[2]))
        field = metadata.fullmatch(line)
        if field:
            # Báo cáo tổng hợp chia mục theo Candidate;
            # proof riêng xác định Candidate ở mức tài liệu.
            boundary = next((h for h in reversed(headings)
                             if re.match(r"Candidate\b", h[2], re.IGNORECASE)), None)
            boundary = boundary or next((h for h in headings if h[1] == 1), None)
            entries.append((field[1], boundary))
    matches = [boundary for identity, boundary in entries if identity == candidate_id]
    if len(matches) != 1:
        return  # Nếu không xác định duy nhất mục được chọn thì giữ hợp đồng trích dẫn có cấu trúc.
    boundary = matches[0]
    if sum(other == boundary for _, other in entries) != 1:
        return
    start, level = (boundary[0], boundary[1]) if boundary else (0, 0)
    end = len(lines)
    if boundary:
        for position, line in active:
            heading = re.match(r"^ {0,3}(#{1,6})\s+", line)
            if position > start and heading and len(heading[1]) <= level:
                end = position
                break
    # Không gán các mục Candidate chưa có nhãn cho marker ở đầu tài liệu;
    # phạm vi mơ hồ phải được thể hiện bằng dữ liệu có cấu trúc.
    if (boundary is None or not re.match(r"Candidate\b", boundary[2], re.IGNORECASE)) and any(
            start < position < end and re.match(r"^ {0,3}#{1,6}\s+Candidate\b", line, re.IGNORECASE)
            for position, line in active):
        return
    observation = r"obs_[0-9a-f]{32}"
    single = re.compile(rf"^ {{0,3}}(?:-\s+)?`?({observation})`?\s*$")
    field = re.compile(r"^ {0,3}(?:-\s+)?(?:\*\*)?(?:observation_ids?|observation(?: ids?)?|source_ids?):(?:\*\*)?\s*(.*)$",
                       re.IGNORECASE)
    # Chỉ nhận trường có cấu trúc ID/danh sách/placeholder đủ rõ để tránh hiểu nhầm câu văn.
    values = re.compile(rf"(?:{observation}|\[REDACTED(?:[^\]]*)\]|[\s`,;\[\]])+")
    claimed: dict[str, list[int]] = {}
    for position, line in active:
        if not start <= position < end:
            continue
        references = set()
        match = single.fullmatch(line)
        if match:
            references.add(match[1])
        match = field.fullmatch(line)
        if match and values.fullmatch(match[1]):
            references.update(re.findall(observation, re.sub(r"\[REDACTED[^\]]*\]", "", match[1])))
        if re.match(r"^ {0,3}#{1,6}\s+", line) or line.strip().startswith("|"):
            references.update(re.findall(observation, re.sub(r"\[REDACTED[^\]]*\]", "", line)))
        for reference in sorted(references):
            claimed.setdefault(reference, []).append(position + 1)
    parent_ids = set(parents)
    missing = {reference: positions for reference, positions in claimed.items() if reference not in parent_ids}
    if missing:
        raise EvidenceSubmissionError("PROOF_PARENT_MISMATCH",
            "proof observation reference lacks a declared primary parent; "
            "correct the candidate artifact and dependent claims before re-registering",
            missing_primary_parents=missing,
        )


def _signature(path: Path) -> tuple[int, int, int, int]:
    return _stat_signature(path.stat())


def _stat_signature(value: os.stat_result) -> tuple[int, int, int, int]:
    return value.st_ino, value.st_size, value.st_mtime_ns, value.st_ctime_ns


def _read_captured_value(path: Path, *, source_binding: EvidenceSource | None = None) -> tuple[bytes, tuple[int, int, int, int]]:
    # Chỉ đọc inode một liên kết đã được ràng buộc khi vùng đường dẫn vẫn còn khớp.
    # Đọc không đệm để tránh nạp ngầm vượt ngân sách byte.
    source = source_binding if source_binding is not None else EvidenceSource(path, path.parent)
    with (nullcontext(source) if source_binding is not None else source), source.open() as handle:
        before = os.fstat(handle.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("evidence artifact must be a regular file")
        captured = bytearray()
        remaining = MAX_EVIDENCE_BYTES + 1
        while remaining:
            source.validate()
            chunk = handle.read(remaining)
            if not chunk:
                break
            captured.extend(chunk)
            remaining -= len(chunk)
        raw = bytes(captured)
        after = os.fstat(handle.fileno())
        source.validate()
    if not 0 < len(raw) <= MAX_EVIDENCE_BYTES:
        raise ValueError("evidence artifact must be nonempty and at most 2 MB")
    if (_stat_signature(before) != _stat_signature(after)
            or before.st_dev != after.st_dev):
        raise ValueError("evidence artifact changed during capture")
    return raw, _stat_signature(after)


def _remember_sensitive(path: Path, digest: str, signature: tuple[int, int, int, int]) -> None:
    if len(_verified_sensitive) >= 1024:
        _verified_sensitive.pop(next(iter(_verified_sensitive)))
    _verified_sensitive[(str(path), digest)] = signature


def _content_id(candidate_id: str, relative: Path, digest: str) -> str:
    key = hashlib.sha256(
        f"{candidate_id}\0{relative.as_posix()}\0{digest}".encode()
    ).hexdigest()[:20]
    return f"ev_{key}"


def _checked_capture_path(path: str, root: Path, approved: bool) -> tuple[Path, Path]:
    # Giữ cổng kiểm tra capture/đọc lại trước khi dựng metadata;
    # kiểm tra tên đường dẫn chưa bảo đảm quyền sở hữu vùng đường dẫn.
    base = root.resolve()
    artifact = (base / path).resolve()
    try:
        relative = artifact.relative_to(base)
    except ValueError as exc:
        raise ValueError("evidence path must stay inside the project") from exc
    if not approved and (
        is_sensitive_path(str(base / path)) or is_sensitive_path(str(artifact))
    ):
        raise UserControlledRefusal("sensitive evidence read requires permission")
    if not artifact.is_file():
        raise ValueError("evidence artifact does not exist")
    return artifact, relative


# Biểu diễn bằng chứng, tham chiếu bản lưu và thông tin kiểm tra tính toàn vẹn
@dataclass(frozen=True, slots=True)
class EvidenceArtifact:
    id: str
    candidate_id: str
    path: str
    sha256: str
    size: int
    source_path: str | None = None

    def requires_read_permission(self, root: Path) -> bool:
        return (
            is_sensitive_path(str(root / self.path))
            or is_sensitive_path(str((root / self.path).resolve()))
            or (self.source_path is not None and is_sensitive_path(self.source_path))
        )

    @classmethod
    def capture(
        cls, candidate_id: str, path: str, root: Path, *, sensitive_read_approved: bool = False,
    ) -> EvidenceArtifact:
        artifact, relative = _checked_capture_path(path, root, sensitive_read_approved)
        with EvidenceSource(artifact, root) as binding:
            raw, signature = _read_captured_value(artifact, source_binding=binding)
        digest = hashlib.sha256(raw).hexdigest()
        if sensitive_read_approved and is_sensitive_path(str(artifact)):
            _remember_sensitive(artifact, digest, signature)
        return cls(_content_id(candidate_id, relative, digest), candidate_id,
                   relative.as_posix(), digest, len(raw))

    @classmethod
    # Lưu bản chụp Evidence tách khỏi file nguồn để các chỉnh sửa sau không viết lại bằng chứng đã đăng ký.
    def capture_immutable_snapshot(
        cls, candidate_id: str, path: str, root: Path, *, sensitive_read_approved: bool = False,
        original_path: str | None = None,
        source_binding: EvidenceSource | None = None,
        publication_check: Callable[[], None] | None = None,
    ) -> EvidenceArtifact:
        """Snapshot a project proof into content-addressed, read-only storage."""
        # Kiểm tra nguồn nằm trong dự án, quyền đọc nhạy cảm và ràng buộc đường dẫn đã duyệt.
        check_worker()
        base = root.resolve()
        source = (base / path).resolve()
        try:
            source.relative_to(base)
        except ValueError as exc:
            raise ValueError("evidence path must stay inside the project") from exc
        provenance_path = original_path or str(base / path)
        sensitive = (
            is_sensitive_path(provenance_path)
            or is_sensitive_path(str(base / path)) or is_sensitive_path(str(source))
        )
        if sensitive and not sensitive_read_approved:
            raise UserControlledRefusal("sensitive evidence snapshot requires permission")
        if not source.is_file():
            raise ValueError("evidence artifact does not exist")
        if source_binding is not None and source_binding.path != source:
            raise ValueError('authorized evidence source path changed')
        # Đọc qua liên kết nguồn đã kiểm tra, che văn bản và áp giới hạn kích thước.
        if source_binding is None:
            with EvidenceSource(source, base) as binding:
                raw, _ = _read_captured_value(source, source_binding=binding)
        else:
            raw, _ = _read_captured_value(source, source_binding=source_binding)
        try:
            snapshot = redact(raw.decode("utf-8")).encode("utf-8")
        except UnicodeDecodeError:
            # Giữ hỗ trợ proof nhị phân; proof văn bản đi qua redactor trước khi lưu bền.
            snapshot = raw
        if not 0 < len(snapshot) <= MAX_EVIDENCE_BYTES:
            raise ValueError("redacted evidence must be nonempty and at most 2 MB")

        # Định danh bản chụp theo nội dung và Candidate, chuẩn bị thư mục lưu riêng tư.
        digest = hashlib.sha256(snapshot).hexdigest()
        candidate_key = hashlib.sha256(candidate_id.encode("utf-8")).hexdigest()[:24]
        storage = base / ".kagent" / "evidence"
        resolved_storage = storage.resolve()
        try:
            resolved_storage.relative_to(base)
        except ValueError as exc:
            raise ValueError("evidence snapshot path must stay inside the project") from exc
        resolved_storage.mkdir(parents=True, exist_ok=True, mode=0o700)
        resolved_storage.chmod(0o700)
        directory = resolved_storage / candidate_key
        directory.mkdir(exist_ok=True, mode=0o700)
        if directory.is_symlink() or directory.resolve().parent != resolved_storage:
            raise ValueError("evidence snapshot directory must stay inside project storage")
        directory.chmod(0o700)
        if sensitive:
            directory = directory / "sensitive"
            if directory.is_symlink():
                raise ValueError("sensitive evidence directory cannot be a symbolic link")
            directory.mkdir(exist_ok=True, mode=0o700)
            if not directory.resolve().is_relative_to(resolved_storage):
                raise ValueError("sensitive evidence directory must stay inside project storage")
            directory.chmod(0o700)
        filename = f"{digest}.proof"
        destination = directory / filename
        relative = destination.relative_to(base)
        if destination.is_symlink():
            raise ValueError("evidence snapshot file cannot be a symbolic link")
        # Công bố không ghi đè; nếu đã có cùng tên thì chỉ tái dùng khi byte và quyền file còn đúng.
        try:
            from .publication import publish
            publish(destination, snapshot, check=publication_check)
        except FileExistsError:
            try:
                existing, _ = _read_captured_value(destination)
            except ValueError as exc:
                # Bản có sẵn rỗng, đổi nội dung hoặc quá lớn phải bị từ chối, không tái dùng hoặc ghi đè.
                raise ValueError("evidence snapshot hash collision") from exc
            if existing != snapshot:
                raise ValueError("evidence snapshot hash collision")
            if destination.stat(follow_symlinks=False).st_mode & 0o777 != 0o400:
                raise ValueError("evidence snapshot integrity conflict")
        # Đọc kiểm tra lại bản đã lưu trước khi trả tham chiếu Evidence bất biến.
        verified, relative = _checked_capture_path(relative.as_posix(), base, sensitive_read_approved)
        if verified.stem != digest:
            raise ValueError("evidence snapshot integrity conflict")
        stored, signature = _read_captured_value(verified)
        if stored != snapshot:
            raise ValueError("evidence snapshot integrity conflict")
        if sensitive_read_approved and is_sensitive_path(str(verified)):
            _remember_sensitive(verified, digest, signature)
        # Đối chiếu đúng giá trị đã chụp;
        # tên file theo hash không cho phép nhận nội dung khác vào cùng bản lưu.
        return cls(_content_id(candidate_id, relative, digest), candidate_id,
                   relative.as_posix(), digest, len(snapshot), source_path=provenance_path)

    @classmethod
    async def capture_immutable_snapshot_async(cls, candidate_id: str, path: str, root: Path,
                                               **kwargs) -> EvidenceArtifact:
        return await run_sync(cls.capture_immutable_snapshot, candidate_id, path, root, **kwargs)

    async def read_verified_async(self, root: Path, *, sensitive_read_approved: bool = False) -> bytes:
        return await run_sync(self.read_verified, root, sensitive_read_approved=sensitive_read_approved)

    def read_verified(self, root: Path, *, sensitive_read_approved: bool = False) -> bytes:
        check_worker()
        path, _ = _checked_capture_path(self.path, root, sensitive_read_approved)
        with EvidenceSource(path, root) as binding:
            raw, _ = _read_captured_value(path, source_binding=binding)
        if len(raw) != self.size or hashlib.sha256(raw).hexdigest() != self.sha256:
            raise ValueError('evidence snapshot integrity conflict')
        return raw

    def is_resolvable(self, root: Path, *, sensitive_read_approved: bool = False) -> bool:
        if self.requires_read_permission(root) and not sensitive_read_approved:
            return False
        try:
            current = self.capture(
                self.candidate_id, self.path, root,
                sensitive_read_approved=sensitive_read_approved,
            )
        except (OSError, ValueError):
            return False
        return replace(current, source_path=self.source_path) == self

    def _resume_roots(self, project_root: Path) -> list[Path]:
        roots = [project_root]
        old_root = Path.cwd().resolve()
        if (
            not (Path(self.path).parts and Path(self.path).parts[0] == "artifacts")
            and old_root != project_root.resolve()
            and old_root.is_relative_to(project_root.resolve())
        ):
            roots.append(old_root)
        return roots

    async def is_resolvable_with_permission(
        self, root: Path, prompter: Prompter, signal: Any = None,
        *, approved_paths: set[str] | None = None,
    ) -> bool:
        from src.tools.execution.file import gate_sensitive_path
        from src.permission.runtime.execution import policy_for

        for base in self._resume_roots(root):
            path = base / self.path
            if not path.resolve().is_relative_to(base.resolve()) or not path.is_file():
                continue
            # Một quyết định đọc chỉ bao phủ nguồn và các lần kiểm checksum
            # của bản dẫn xuất bất biến trong chính thao tác này.
            policy = policy_for(prompter)
            managed = bool(policy and Path(self.path).parts[:2] == (".kagent", "evidence"))
            if managed:
                assert policy is not None
                policy.require_evidence(self, base)
            gated = self.source_path if self.source_path and (managed or is_sensitive_path(self.source_path)) else str(path)
            if approved_paths is None or gated not in approved_paths:
                await gate_sensitive_path(prompter, gated, "read evidence", signal)
                if approved_paths is not None:
                    approved_paths.add(gated)
            if managed:
                assert policy is not None
                policy.require_evidence(self, base)
            if await run_sync(self.is_resolvable, base, sensitive_read_approved=True):
                return True
        return False

    def is_available_for_resume(self, root: Path) -> bool:
        # Kiểm tra trạng thái không tương tác; nội dung nhạy cảm được xác minh qua công cụ có cổng quyền.
        for base in self._resume_roots(root):
            if not self.requires_read_permission(base):
                if self.is_resolvable(base):
                    return True
                continue
            path = (base / self.path).resolve()
            try:
                if (
                    path.is_relative_to(base.resolve()) and path.is_file()
                    and _verified_sensitive.get((str(path), self.sha256)) == _signature(path)
                ):
                    return True
            except OSError:
                pass
        return False

    def is_resolvable_for_resume(self, project_root: Path) -> bool:
        # Cho phép tìm proof theo thư mục làm việc cũ khi tiếp tục từ đúng thư mục đó.
        if self.is_resolvable(project_root):
            return True
        parts = Path(self.path).parts
        if parts and parts[0] == "artifacts":
            return False
        old_root = Path.cwd().resolve()
        try:
            old_root.relative_to(project_root.resolve())
        except ValueError:
            return False
        return old_root != project_root.resolve() and self.is_resolvable(old_root)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "candidate_id": self.candidate_id,
            "path": self.path,
            "sha256": self.sha256,
            "size": self.size,
            **({"source_path": self.source_path} if self.source_path is not None else {}),
        }

    @classmethod
    def from_dict(cls, value: Any) -> EvidenceArtifact | None:
        if not isinstance(value, dict):
            return None
        try:
            item = cls(
                id=value["id"], candidate_id=value["candidate_id"],
                path=value["path"], sha256=value["sha256"], size=value["size"],
                source_path=value.get("source_path"),
            )
        except (KeyError, TypeError):
            return None
        if (
            not all(isinstance(x, str) and x for x in (item.id, item.candidate_id, item.path, item.sha256))
            or not isinstance(item.size, int) or isinstance(item.size, bool)
            or not 0 < item.size <= MAX_EVIDENCE_BYTES
            or not item.id.startswith("ev_")
            or (item.source_path is not None and not isinstance(item.source_path, str))
        ):
            return None
        return item


async def verify_evidence_reads(
    artifacts: list[EvidenceArtifact], root: Path, prompter: Prompter, signal: Any,
    *, approved_paths: set[str] | None = None,
) -> bool:
    # Chỉ dùng lại quyết định đọc đúng nguồn trong phạm vi một thao tác công cụ hiện tại.
    if approved_paths is None:
        approved_paths = set()
    for artifact in artifacts:
        if not await artifact.is_resolvable_with_permission(
            root, prompter, signal, approved_paths=approved_paths,
        ):
            return False
    return True
