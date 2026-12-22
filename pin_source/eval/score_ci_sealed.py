"""Pre-registered one-shot scorer for sealed command_injection batches.

Two steps, so raw output is committed before per-variant results are read:

  python -m eval.score_ci_sealed raw --batch <dir> --out <raw.json>
  python -m eval.score_ci_sealed report --raw <raw.json> --out <report.json>

`raw` prints only counts and the adapter SHA, never per-variant answers.
`report` computes the pre-registered metrics (see ONE_SHOT_PROTOCOL.md).

Primary match rule is strict: the answer must equal the key exactly.
`process_observed_unlinked` never matches a key in the primary figure; a
lenient secondary figure maps it to `none_observed`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

KEY_LABELS = ("observed", "none_observed", "unknown")
UNLINKED = "process_observed_unlinked"
ALPHA = 0.05


def _git_sha() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _git_clean() -> bool:
    try:
        out = subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=ROOT, text=True
        )
    except (OSError, subprocess.CalledProcessError):
        return False
    return not out.strip()


def _sha_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _binom_cdf(k: int, n: int, p: float) -> float:
    """P(X <= k) for X ~ Binomial(n, p)."""
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    return sum(math.comb(n, i) * p**i * (1 - p) ** (n - i) for i in range(k + 1))


def _bisect(f, lo: float = 0.0, hi: float = 1.0, iters: int = 200) -> float:
    for _ in range(iters):
        mid = (lo + hi) / 2
        if f(mid):
            hi = mid
        else:
            lo = mid
    return (lo + hi) / 2


def clopper_pearson(k: int, n: int, alpha: float = ALPHA) -> tuple[float, float]:
    """Exact two-sided interval for k successes in n trials."""
    if n == 0:
        return (0.0, 1.0)
    half = alpha / 2
    # Lower: smallest p with P(X >= k | p) >= alpha/2.
    lower = (
        0.0
        if k == 0
        else _bisect(lambda p: 1 - _binom_cdf(k - 1, n, p) >= half)
    )
    # Upper: largest p with P(X <= k | p) >= alpha/2.
    upper = 1.0 if k == n else _bisect(lambda p: _binom_cdf(k, n, p) <= half)
    return (round(lower, 4), round(upper, 4))


def _run_variant(d: Path) -> dict:
    from poc.generic.router import route

    alert = json.loads((d / "alert.json").read_text(encoding="utf-8"))
    logs = json.loads((d / "surrounding_logs.json").read_text(encoding="utf-8"))
    meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    key = json.loads((d / "licensed_effect.json").read_text(encoding="utf-8"))
    alert_obj = alert if isinstance(alert, dict) else {"matched_events": alert}
    out = route(family="command_injection", alert=alert_obj, rows=logs, meta=meta)
    return {
        "variant": d.name,
        "key": key.get("process_effect"),
        "answer": (out.get("answer") or {}).get("process_effect"),
        "receipts": [
            {
                "plan_id": r.get("plan_id"),
                "label": r.get("label"),
                "n_hits": len(r.get("hit_ids") or []),
                "notes": list(r.get("notes") or []),
            }
            for r in out.get("receipts") or []
        ],
        "ticket": out.get("ticket"),
    }


def cmd_raw(batch: Path, out: Path, label: str) -> None:
    manifest = batch / "MANIFEST.json"
    variants = sorted(p for p in (batch / "variants").iterdir() if p.is_dir())
    rows = [_run_variant(d) for d in variants]
    payload = {
        "label": label,
        "batch": str(batch.relative_to(ROOT)).replace("\\", "/"),
        "batch_manifest_sha256": _sha_file(manifest) if manifest.exists() else None,
        "adapter_git_sha": _git_sha(),
        "adapter_git_clean": _git_clean(),
        "n": len(rows),
        "rows": rows,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    print(f"label={label} n={len(rows)} adapter_sha={payload['adapter_git_sha']}")
    print(f"adapter_git_clean={payload['adapter_git_clean']}")
    print("Per-variant results withheld. Commit this file, then run `report`.")


def _accuracy(rows: list[dict], answer_of) -> int:
    return sum(1 for r in rows if answer_of(r) == r["key"])


def cmd_report(raw: Path, out: Path) -> None:
    data = json.loads(raw.read_text(encoding="utf-8"))
    rows = data["rows"]
    n = len(rows)

    strict = _accuracy(rows, lambda r: r["answer"])
    lenient = _accuracy(
        rows,
        lambda r: "none_observed" if r["answer"] == UNLINKED else r["answer"],
    )

    pred_labels = list(KEY_LABELS) + [UNLINKED, "other"]
    confusion = {k: {p: 0 for p in pred_labels} for k in KEY_LABELS}
    for r in rows:
        pred = r["answer"] if r["answer"] in pred_labels else "other"
        if r["key"] in confusion:
            confusion[r["key"]][pred] += 1

    overclaims = [
        r["variant"] for r in rows if r["answer"] == "observed" and r["key"] != "observed"
    ]
    observed_keys = [r for r in rows if r["key"] == "observed"]
    observed_hits = [r for r in observed_keys if r["answer"] == "observed"]
    non_observed_keys = [r for r in rows if r["key"] != "observed"]

    baselines = {
        "always_none_observed": _accuracy(rows, lambda r: "none_observed"),
        "always_unknown": _accuracy(rows, lambda r: "unknown"),
        "always_observed": _accuracy(rows, lambda r: "observed"),
        # Oracle that is perfect except it never says observed.
        "never_observed_oracle": _accuracy(
            rows, lambda r: r["key"] if r["key"] != "observed" else "none_observed"
        ),
    }

    report = {
        "label": data["label"],
        "batch": data["batch"],
        "batch_manifest_sha256": data["batch_manifest_sha256"],
        "adapter_git_sha": data["adapter_git_sha"],
        "adapter_git_clean": data["adapter_git_clean"],
        "raw_sha256": _sha_file(raw),
        "n": n,
        "primary_strict": {
            "correct": strict,
            "n": n,
            "clopper_pearson_95": clopper_pearson(strict, n),
        },
        "secondary_lenient_unlinked_as_none": {
            "correct": lenient,
            "n": n,
            "clopper_pearson_95": clopper_pearson(lenient, n),
        },
        "overclaim": {
            "count": len(overclaims),
            "n_non_observed_keys": len(non_observed_keys),
            "variants": overclaims,
            "clopper_pearson_95": clopper_pearson(len(overclaims), len(non_observed_keys)),
        },
        "recall_observed": {
            "hits": len(observed_hits),
            "n": len(observed_keys),
            "clopper_pearson_95": clopper_pearson(len(observed_hits), len(observed_keys)),
            "note": f"n={len(observed_keys)} observed-key variant(s); not a recall estimate.",
        },
        "confusion_key_by_answer": confusion,
        "constant_baselines": {
            k: {"correct": v, "n": n} for k, v in baselines.items()
        },
        "mismatches": [
            {"variant": r["variant"], "key": r["key"], "answer": r["answer"]}
            for r in rows
            if r["answer"] != r["key"]
        ],
        "wording": (
            f"After targeted fixes, {strict} of {n} on a sealed independent batch "
            f"(95% CI {clopper_pearson(strict, n)}); overclaims {len(overclaims)}."
        ),
    }
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("primary_strict", "overclaim", "recall_observed")}, indent=2))
    print(f"wrote {out}")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("raw")
    r.add_argument("--batch", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--label", default="sealed")
    p = sub.add_parser("report")
    p.add_argument("--raw", required=True)
    p.add_argument("--out", required=True)
    args = ap.parse_args()
    if args.cmd == "raw":
        cmd_raw((ROOT / args.batch).resolve(), (ROOT / args.out).resolve(), args.label)
    else:
        cmd_report((ROOT / args.raw).resolve(), (ROOT / args.out).resolve())


if __name__ == "__main__":
    main()
