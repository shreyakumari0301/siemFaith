"""Stable hash over everything that can move fair-table numbers.

Tables with different eval_id values are non-comparable. scorer_id alone is
not enough: prompts, writer temp/model, reader (in scorer.py), and fixture
pins also change results.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Order matters for readability of the digest input, not for security.
_EVAL_FILES = (
    ROOT / "eval" / "scorer.py",
    ROOT / "eval" / "licensed.py",
    ROOT / "eval" / "post_auth.py",
    ROOT / "poc" / "stage_a.py",
    ROOT / "poc" / "post_login.py",
    ROOT / "poc" / "v2" / "caps.py",
    ROOT / "poc" / "stage_d.py",
    ROOT / "eval" / "systems.py",
    ROOT / "eval" / "llm.py",
    ROOT / "eval" / "run_bench.py",
    ROOT / "data" / "manifest.json",
)


def _digest(git_sha: str, dirty: bool) -> str:
    """First 16 hex chars of SHA-256 over the commit and the pinned files.

    A dirty tree is not hashed. Callers must refuse or record git_dirty instead.
    """
    h = hashlib.sha256()
    h.update(b"git\0")
    h.update(git_sha.encode("utf-8"))
    h.update(b"\0clean\0" if not dirty else b"\0dirty\0")
    for path in _EVAL_FILES:
        h.update(path.name.encode("utf-8"))
        h.update(b"\0")
        if path.exists():
            h.update(path.read_bytes())
        h.update(b"\n")
    return h.hexdigest()[:16]


def stamped_eval_id(status: dict | None = None) -> str:
    """Pin id, or the literal not_a_pin when the tree is dirty.

    Run files must store this next to git_sha and git_dirty. A dirty tree never
    receives a hash that could be compared with a clean pin.
    """
    status = pin_status() if status is None else status
    if not status.get("git_clean") or status.get("git_sha") in ("", "unknown", None):
        return "not_a_pin"
    return eval_id()


def run_header(status: dict | None = None) -> dict[str, str | bool]:
    """Fields every run file records. Identifies a dirty tree from the file alone."""
    status = pin_status() if status is None else status
    dirty = not bool(status.get("git_clean"))
    return {
        "eval_id": stamped_eval_id(status),
        "git_sha": str(status.get("git_sha") or "unknown"),
        "git_dirty": dirty,
    }


def eval_id() -> str:
    """Pin id. Not computable when the worktree is dirty."""
    status = pin_status()
    if not status["git_clean"] or status["git_sha"] in ("", "unknown"):
        raise SystemExit(
            f"eval_id is not a pin on a dirty tree (sha={status['git_sha']}, "
            f"git_dirty={not status['git_clean']}). Commit first. "
            "A run file must record git_sha and git_dirty instead of this id."
        )
    return _digest(str(status["git_sha"]), False)


# Runner outputs. Gitignored, and also dropped here so a run that writes into
# runs/ cannot make the next runner look dirty.
# freeze/manifest.json and freeze/stage_a_vs_key.json are regenerable stamps:
# rebuilding them after a content commit must not block eval_id / clean pin.
_OUTPUT_PREFIXES = ("runs/",)
_REGENERABLE_PIN_STAMPS = frozenset(
    {
        "freeze/manifest.json",
        "freeze/stage_a_vs_key.json",
    }
)


def _porcelain_path(line: str) -> str:
    path = line[3:] if len(line) > 3 else line
    path = path.split(" -> ")[-1].strip().strip('"').replace("\\", "/")
    return path


def porcelain_is_dirty(porcelain: str) -> bool:
    """True if any status line is outside the output directories."""
    for line in porcelain.splitlines():
        if not line.strip():
            continue
        path = _porcelain_path(line)
        if path.startswith(_OUTPUT_PREFIXES) or path in _REGENERABLE_PIN_STAMPS:
            continue
        return True
    return False


def pin_status() -> dict[str, str | bool]:
    """HEAD sha and whether the worktree is clean.

    Untracked files count as dirty. Files under runs/ do not: runners write
    there, and that output is not part of the pin. A '-dirty' suffix is not a pin.
    """
    import subprocess

    try:
        sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, stderr=subprocess.DEVNULL
        ).strip()
        porcelain = subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=ROOT, text=True, stderr=subprocess.DEVNULL
        )
    except (OSError, subprocess.CalledProcessError):
        return {"git_sha": "unknown", "git_clean": False}
    return {"git_sha": sha, "git_clean": not porcelain_is_dirty(porcelain)}


def git_sha() -> str:
    """HEAD sha, with '-dirty' when the worktree has uncommitted changes."""
    status = pin_status()
    sha = str(status["git_sha"])
    return sha if status["git_clean"] else f"{sha}-dirty"


def require_clean_pin() -> dict[str, str | bool]:
    """Refuse to start a runner unless HEAD is clean.

    `--allow-dirty` on the command line overrides and is removed from argv so
    argparse does not see it. The returned record has git_clean false, and the
    output is not a pin.
    """
    import sys

    status = pin_status()
    if "--allow-dirty" in sys.argv:
        sys.argv.remove("--allow-dirty")
        print(
            "\n"
            "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n"
            f"DIRTY TREE  sha={status['git_sha']}  git_dirty=true\n"
            "This run is not a pin. eval_id will be recorded as not_a_pin.\n"
            "Do not compare this file with any clean-tree result.\n"
            "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n",
            flush=True,
        )
        status = {**status, "git_clean": False, "allow_dirty": True}
        return status
    if not status["git_clean"] or status["git_sha"] in ("", "unknown"):
        raise SystemExit(
            f"Refusing to start: worktree is not a clean pin (sha={status['git_sha']}). "
            "Commit first. Pass --allow-dirty only for a dry run; that output is not a pin."
        )
    status["allow_dirty"] = False
    return status


def eval_id_parts() -> dict[str, str]:
    """Per-file digests for debugging which pin moved."""
    out: dict[str, str] = {}
    for path in _EVAL_FILES:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()[:16] if path.exists() else "missing"
        out[str(path.relative_to(ROOT)).replace("\\", "/")] = digest
    status = pin_status()
    out["git_sha"] = str(status["git_sha"])
    out["git_dirty"] = "false" if status["git_clean"] else "true"
    out["eval_id"] = eval_id() if status["git_clean"] else "not_a_pin"
    return out
