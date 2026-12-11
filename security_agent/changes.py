"""Work out exactly which files and lines a pull request changes.

Everything downstream is limited to these line ranges, so the review covers
the change under discussion and not the whole repository.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field

HUNK_HEADER = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
PLUS_FILE = re.compile(r"^\+\+\+ (?:b/)?(.+?)(?:\t|$)")


class ChangeError(RuntimeError):
    """Raised when the change set cannot be collected from git."""


@dataclass
class FileChange:
    path: str
    status: str = "modified"
    added: set[int] = field(default_factory=set)
    binary: bool = False


@dataclass
class ChangeSet:
    base: str
    head: str
    resolved_base: str = ""
    resolved_head: str = ""
    files: dict[str, FileChange] = field(default_factory=dict)

    def paths(self) -> list[str]:
        """Files worth scanning: changed, with added lines, not binary."""
        return [p for p, f in sorted(self.files.items()) if f.added and not f.binary]

    def added_lines(self, path: str) -> set[int]:
        change = self.files.get(path)
        return set(change.added) if change else set()

    def total_added(self) -> int:
        return sum(len(f.added) for f in self.files.values())

    def not_scanned(self) -> list[dict]:
        items = []
        for path, change in sorted(self.files.items()):
            if change.binary:
                items.append({"path": path, "reason": "binary file, not scanned"})
            elif change.status.upper().startswith("D"):
                items.append({"path": path, "reason": "file deleted in this PR"})
            elif not change.added:
                items.append({"path": path, "reason": "no added lines (deletions only)"})
        return items


def _git(repo: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", repo, "-c", "core.quotepath=false", *args],
        capture_output=True,
        text=True,
        timeout=300,
    )


def collect(repo: str, base: str, head: str) -> ChangeSet:
    """Collect added line numbers per changed file between base and head."""
    check = _git(repo, "rev-parse", "--is-inside-work-tree")
    if check.returncode != 0:
        raise ChangeError(f"{repo} is not a git work tree: {check.stderr.strip()}")

    merge_base = _git(repo, "merge-base", base, head)
    if merge_base.returncode == 0 and merge_base.stdout.strip():
        diff_base = merge_base.stdout.strip()
    else:
        diff_base = base

    resolved_base = _git(repo, "rev-parse", diff_base)
    resolved_head = _git(repo, "rev-parse", head)
    changes = ChangeSet(
        base=base,
        head=head,
        resolved_base=resolved_base.stdout.strip() if resolved_base.returncode == 0 else diff_base,
        resolved_head=resolved_head.stdout.strip() if resolved_head.returncode == 0 else head,
    )

    name_status = _git(repo, "diff", "--name-status", "-M", diff_base, head)
    if name_status.returncode != 0:
        raise ChangeError(f"git diff failed: {name_status.stderr.strip()}")

    for line in name_status.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        status, path = parts[0], parts[-1]
        changes.files[path] = FileChange(path=path, status=status)

    numstat = _git(repo, "diff", "--numstat", "-M", diff_base, head)
    if numstat.returncode == 0:
        for line in numstat.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            added, _removed, path = parts[0], parts[1], parts[-1]
            change = changes.files.get(path)
            if change is not None and added == "-":
                change.binary = True

    diff = _git(repo, "diff", "--unified=0", "--no-color", "-M", diff_base, head)
    if diff.returncode != 0:
        raise ChangeError(f"git diff failed: {diff.stderr.strip()}")

    current: FileChange | None = None
    for line in diff.stdout.splitlines():
        if line.startswith("+++ "):
            match = PLUS_FILE.match(line)
            if not match or match.group(1) == "/dev/null":
                current = None
                continue
            path = match.group(1)
            current = changes.files.get(path)
            if current is None:
                current = changes.files[path] = FileChange(path=path)
            continue
        if line.startswith("--- ") or line.startswith("diff --git"):
            continue
        hunk = HUNK_HEADER.match(line)
        if hunk and current is not None:
            new_start = int(hunk.group(2))
            new_count = int(hunk.group(3)) if hunk.group(3) is not None else 1
            for number in range(new_start, new_start + new_count):
                current.added.add(number)

    return changes


def remote_url(repo: str) -> str:
    remote = _git(repo, "config", "--get", "remote.origin.url")
    return remote.stdout.strip() if remote.returncode == 0 else ""


def read_at(repo: str, ref: str, path: str) -> str:
    """Read a file as it exists at a ref, falling back to the working tree."""
    shown = _git(repo, "show", f"{ref}:{path}")
    if shown.returncode == 0:
        return shown.stdout
    try:
        with open(f"{repo}/{path}", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError as exc:
        raise ChangeError(f"cannot read {path}: {exc}") from exc
