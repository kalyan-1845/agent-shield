"""Git diff discovery with Chainguard Checks support and safe repo fallbacks."""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

IGNORED_DIRS = {
    ".git",
    ".chainguard",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
    ".mypy_cache",
    "coverage",
    "vendor",
}

BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp3",
    ".mp4",
    ".wav",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".pyc",
    ".bin",
    ".sqlite",
    ".db",
}

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB cap keeps scans fast in microVMs.
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass(frozen=True)
class DiffTarget:
    """Represents a file and the specific 1-indexed lines to scan."""

    rel_path: str
    added_lines: Optional[Set[int]] = None  # None means scan entire file.


def _run_git(args: List[str], cwd: Path) -> Tuple[int, str]:
    """Execute a git command safely without raising on non-zero exit codes."""
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        return proc.returncode, proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""


def _resolve_base_ref(repo_root: Path, explicit_base: Optional[str]) -> Optional[str]:
    """Pick the best git base commit for PR diffing (Chainguard env var first)."""
    candidates: List[str] = []
    if explicit_base:
        candidates.append(explicit_base)
    cg_base = os.environ.get("CHAINGUARD_BASE_REVISION", "").strip()
    if cg_base:
        candidates.append(cg_base)
    gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
    if gh_base:
        candidates.append(f"origin/{gh_base}")
        candidates.append(gh_base)

    for candidate in candidates:
        code, _ = _run_git(["rev-parse", "--verify", f"{candidate}^{{commit}}"], repo_root)
        if code == 0:
            return candidate
    return None


def parse_unified_diff(diff_text: str) -> Dict[str, Set[int]]:
    """Parse git unified diff output into {rel_path: set_of_added_line_numbers}."""
    added: Dict[str, Set[int]] = {}
    current_file: Optional[str] = None
    new_line = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip()
            added.setdefault(current_file, set())
            continue
        if raw_line.startswith("+++ /dev/null"):
            current_file = None
            continue
        if current_file is None:
            continue
        match = HUNK_RE.match(raw_line)
        if match:
            new_line = int(match.group(1))
            continue
        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            added[current_file].add(new_line)
            new_line += 1
        elif raw_line.startswith(" "):
            new_line += 1

    return {path: lines for path, lines in added.items() if lines}


def should_skip_path(rel_path: str) -> bool:
    """Return True if a relative path should be excluded from scanning."""
    normalized = rel_path.replace("\\", "/")
    parts = Path(normalized).parts
    if any(part in IGNORED_DIRS for part in parts[:-1]):
        return True
    if Path(normalized).suffix.lower() in BINARY_EXTENSIONS:
        return True
    # Avoid self-flagging agent-shield's own rules/tests/demo generator if copied inside .chainguard.
    if normalized.startswith(".chainguard/agent_shield/"):
        return True
    return False


def discover_diff_targets(repo_root: Path, base_ref: Optional[str] = None) -> Tuple[List[DiffTarget], str]:
    """Return targets from git PR diff when available, otherwise an empty list on clean PR."""
    resolved = _resolve_base_ref(repo_root, base_ref)
    if resolved:
        code, diff_out = _run_git(["diff", "--unified=0", "--no-color", resolved, "HEAD"], repo_root)
        if code == 0:
            parsed = parse_unified_diff(diff_out)
            targets = [
                DiffTarget(rel_path=path, added_lines=lines)
                for path, lines in sorted(parsed.items())
                if not should_skip_path(path)
            ]
            return targets, f"diff:{resolved[:12]}..HEAD"

    # Fallback: scan repository files if running standalone outside a PR context.
    return discover_all_targets(repo_root), "full-repo"


def discover_all_targets(repo_root: Path) -> List[DiffTarget]:
    """Discover all non-binary, non-ignored text files in the repository."""
    targets: List[DiffTarget] = []
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
        for filename in sorted(files):
            full_path = Path(root) / filename
            rel_path = full_path.relative_to(repo_root).as_posix()
            if should_skip_path(rel_path):
                continue
            try:
                if full_path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            targets.append(DiffTarget(rel_path=rel_path, added_lines=None))
    return targets


def read_text_safely(full_path: Path) -> Optional[List[str]]:
    """Read UTF-8 text lines, returning None if file is binary or unreadable."""
    try:
        raw = full_path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = raw.decode("latin-1")
        except UnicodeDecodeError:
            return None
    return text.splitlines()
