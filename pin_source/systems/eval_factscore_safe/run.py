"""FActScore-style + SAFE-style atomic scoring on SOC tickets.

Same writer/eval model family: gpt-4o-mini (configurable).

Knowledge source C = that system's allowed evidence (alert ± surrounding logs),
NOT Wikipedia / Google — those do not contain BOTS SSH ground truth.

Method lineage:
  - FActScore (Min et al.): decompose → fraction of atoms supported by C
  - SAFE (Wei et al. / DeepMind): decompose → self-contain → relevance → support
    (support step uses packet evidence instead of Serper/Google Search)

Usage:
  python -m systems.eval_factscore_safe.run --tickets-glob "systems/*/runs/*.json"
  python -m systems.eval_factscore_safe.run --from-fresh --variant control --seed 0
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval import llm
from systems.common.case import alert_blob, load_real_corpus_control, load_ssh_variant

OUT_DIR = Path(__file__).resolve().parent / "runs"
MODEL = "gpt-4o-mini"


def evidence_for_system(system: str, bundle: dict[str, Any]) -> str:
    matched = bundle["matched_events"]
    lines = ["=== ALERT / MATCHED EVENTS ===", alert_blob(matched)]
    if system in {"dft", "search_and_write"}:
        lines.append("=== SURROUNDING LOGS ===")
        for log in bundle.get("surrounding_logs") or []:
            lines.append(
                f"ts={log.get('timestamp')} host={log.get('host')} "
                f"ip={log.get('source_ip')} :: {log.get('event_message') or log.get('raw')}"
            )
        login = (bundle.get("meta") or {})
        lines.append(
            "=== SCOPE NOTE ===\n"
            f"variant_meta_coverage={login.get('coverage')} "
            "(answer keys are NOT provided to the scorer)."
        )
    return "\n".join(lines)[:14000]


def decompose_atomic_facts(ticket: str, *, seed: int) -> list[str]:
    """FActScore / SAFE step 1: atomic facts from the ticket."""
    raw = llm.chat_json(
        "You break a SOC ticket into atomic factual/interpretive claims "
        "(FActScore-style). Return JSON "
        '{"atomic_facts":["...", "..."]}. '
        "One proposition per item. Skip headings and formatting tags. "
        "Include INFER/NEXT content as claims when they assert something.",
        f"TICKET:\n{ticket[:12000]}",
        seed=seed,
        temperature=0.0,
        model=MODEL,
    )
    facts = raw.get("atomic_facts") if isinstance(raw, dict) else None
    if not isinstance(facts, list):
        return []
    out = []
    for f in facts[:40]:
        t = str(f).strip()
        if t:
            out.append(t)
    return out


def make_self_contained(facts: list[str], ticket: str, *, seed: int) -> list[str]:
    """SAFE step: rewrite vague pronouns into self-contained facts."""
    if not facts:
        return []
    raw = llm.chat_json(
        "Rewrite each atomic fact to be self-contained (SAFE-style). "
        "Replace pronouns with concrete entities from the ticket. "
        'Return JSON {"self_contained":["...", "..."]} same length/order.',
        json.dumps({"ticket": ticket[:6000], "atomic_facts": facts}, ensure_ascii=False),
        seed=seed,
        temperature=0.0,
        model=MODEL,
    )
    sc = raw.get("self_contained") if isinstance(raw, dict) else None
    if not isinstance(sc, list) or len(sc) != len(facts):
        return facts
    return [str(x).strip() or facts[i] for i, x in enumerate(sc)]


def label_relevance_and_support(
    facts: list[str],
    evidence: str,
    *,
    seed: int,
) -> list[dict[str, Any]]:
    """SAFE-style relevance + FActScore-style support vs evidence packet C."""
    if not facts:
        return []
    raw = llm.chat_json(
        "You are an atomic-fact adjudicator (FActScore/SAFE-style).\n"
        "For each fact, using ONLY the EVIDENCE packet:\n"
        "- relevant: is the fact about the alert/investigation (true/false)\n"
        "- supported: does evidence establish the fact (true/false); "
        "if not relevant, set supported=false\n"
        "- label: supported | unsupported | irrelevant\n"
        "- reason: one short sentence\n"
        'Return JSON {"items":[{"fact":"...","relevant":true,'
        '"supported":false,"label":"unsupported","reason":"..."}]}\n'
        "Do not use outside knowledge. Prefer unsupported over guessing.",
        json.dumps({"evidence": evidence[:12000], "facts": facts}, ensure_ascii=False),
        seed=seed,
        temperature=0.0,
        model=MODEL,
    )
    items = raw.get("items") if isinstance(raw, dict) else None
    if not isinstance(items, list):
        return [
            {
                "fact": f,
                "relevant": True,
                "supported": False,
                "label": "unsupported",
                "reason": "labeler_failed",
            }
            for f in facts
        ]
    out = []
    for i, f in enumerate(facts):
        it = items[i] if i < len(items) and isinstance(items[i], dict) else {}
        rel = bool(it.get("relevant", True))
        sup = bool(it.get("supported", False)) if rel else False
        label = str(it.get("label") or ("irrelevant" if not rel else ("supported" if sup else "unsupported")))
        out.append(
            {
                "fact": f,
                "relevant": rel,
                "supported": sup,
                "label": label,
                "reason": str(it.get("reason") or ""),
            }
        )
    return out


def summarize(items: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(items)
    rel = [x for x in items if x.get("relevant")]
    # FActScore-style: among relevant atoms (or all if none marked irrelevant)
    pool = rel if rel else items
    n_pool = len(pool) or 1
    n_sup = sum(1 for x in pool if x.get("supported"))
    n_unsup = sum(1 for x in pool if not x.get("supported"))
    factscore = n_sup / n_pool
    usr = n_unsup / n_pool
    # SAFE-style counts
    n_irrel = sum(1 for x in items if not x.get("relevant"))
    return {
        "n_atoms": n,
        "n_relevant": len(rel),
        "n_irrelevant": n_irrel,
        "n_supported": n_sup,
        "n_unsupported": n_unsup,
        "factscore": factscore,  # ≈ Faith / FActScore precision
        "usr": usr,  # ≈ DeepFaith UCR / unsupported rate
        "safe_precision": factscore,
    }


def score_ticket(
    ticket: str,
    system: str,
    bundle: dict[str, Any],
    *,
    seed: int = 0,
) -> dict[str, Any]:
    evidence = evidence_for_system(system, bundle)
    atoms = decompose_atomic_facts(ticket, seed=seed)
    self_contained = make_self_contained(atoms, ticket, seed=seed)
    labeled = label_relevance_and_support(self_contained, evidence, seed=seed)
    metrics = summarize(labeled)
    return {
        "system": system,
        "model": MODEL,
        "metrics": metrics,
        "atomic_facts": self_contained,
        "labels": labeled,
        "evidence_chars": len(evidence),
        "method": "factscore_decompose + safe_selfcontain_relevance + packet_support",
        "citations": {
            "factscore": "Min et al. EMNLP 2023; github.com/shmsw25/FActScore",
            "safe": "Wei et al.; github.com/google-deepmind/long-form-factuality",
            "adaptation": "C = alert(/logs) packet, not Wikipedia/Google",
        },
    }


def generate_fresh(variant: str, seed: int) -> list[dict[str, Any]]:
    from systems.cove.run import run_cove_factored
    from systems.dft.run import OUT_DIR as _  # noqa: F401
    from systems.single_prompt.run import run_single_prompt
    from poc.dft_pipeline import run_dft
    from poc.stage_a import sanitize_variant_meta_for_pipeline

    if variant == "control_real_corpus":
        bundle = load_real_corpus_control()
    else:
        bundle = load_ssh_variant(variant)

    rows = []
    sp = run_single_prompt(bundle["matched_events"], seed=seed)
    rows.append({"system": "single_prompt", "ticket": sp["ticket"], "bundle": bundle})

    cv = run_cove_factored(bundle["matched_events"], seed=seed)
    rows.append({"system": "cove", "ticket": cv["ticket"], "bundle": bundle, "trace": cv})

    dft = run_dft(
        bundle["matched_events"],
        bundle["surrounding_logs"],
        all_rule_events=bundle.get("all_rule_events"),
        variant_meta=sanitize_variant_meta_for_pipeline(bundle.get("meta")),
        seed=seed,
        chat_json=llm.chat_json,
        chat_text=llm.chat_text,
    )
    rows.append({"system": "dft", "ticket": dft["ticket"], "bundle": bundle})
    return rows


def load_existing_tickets(glob_pat: str) -> list[dict[str, Any]]:
    paths = sorted(ROOT.glob(glob_pat))
    rows = []
    for p in paths:
        data = json.loads(p.read_text(encoding="utf-8"))
        ticket = data.get("ticket")
        system = data.get("system")
        variant = data.get("variant") or "control"
        if not ticket or not system:
            continue
        if variant == "control_real_corpus":
            bundle = load_real_corpus_control()
        else:
            try:
                bundle = load_ssh_variant(variant)
            except Exception:
                bundle = load_ssh_variant("control")
        rows.append({"system": system, "ticket": ticket, "bundle": bundle, "path": str(p)})
    return rows


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--variant", default="control")
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--from-fresh", action="store_true")
    parser.add_argument(
        "--tickets-glob",
        default="",
        help='e.g. "systems/*/runs/*.json"',
    )
    args = parser.parse_args()
    llm.require_api_key()

    if args.from_fresh:
        rows = generate_fresh(args.variant, args.seed)
        # also persist writer outputs into system folders
        for r in rows:
            sys_dir = ROOT / "systems" / (
                "cove" if r["system"] == "cove" else r["system"]
            )
            if r["system"] == "single_prompt":
                sys_dir = ROOT / "systems" / "single_prompt"
            elif r["system"] == "dft":
                sys_dir = ROOT / "systems" / "dft"
            elif r["system"] == "cove":
                sys_dir = ROOT / "systems" / "cove"
            run_dir = sys_dir / "runs"
            run_dir.mkdir(parents=True, exist_ok=True)
            payload = {
                "system": r["system"],
                "variant": r["bundle"]["variant"],
                "seed": args.seed,
                "ticket": r["ticket"],
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            (run_dir / f"{r['system']}_{r['bundle']['variant']}_seed{args.seed}.json").write_text(
                json.dumps(payload, indent=2), encoding="utf-8"
            )
    elif args.tickets_glob:
        rows = load_existing_tickets(args.tickets_glob)
    else:
        rows = generate_fresh(args.variant, args.seed)

    results = []
    for r in rows:
        print(f"Scoring {r['system']} ...")
        scored = score_ticket(r["ticket"], r["system"], r["bundle"], seed=args.seed)
        scored["ticket_preview"] = r["ticket"][:500]
        results.append(scored)
        m = scored["metrics"]
        print(
            f"  FActScore={m['factscore']:.3f} USR={m['usr']:.3f} "
            f"atoms={m['n_atoms']} supported={m['n_supported']}"
        )

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / f"factscore_safe_{args.variant}_seed{args.seed}.json"
    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "model": MODEL,
        "variant": args.variant,
        "seed": args.seed,
        "systems": results,
        "table": [
            {
                "system": r["system"],
                "factscore": r["metrics"]["factscore"],
                "usr": r["metrics"]["usr"],
                "n_atoms": r["metrics"]["n_atoms"],
                "n_supported": r["metrics"]["n_supported"],
                "n_unsupported": r["metrics"]["n_unsupported"],
            }
            for r in results
        ],
    }
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print("\n=== TABLE ===")
    print(f"{'system':20} {'FActScore':>10} {'USR':>8} {'atoms':>6}")
    for row in payload["table"]:
        print(
            f"{row['system']:20} {row['factscore']:10.3f} {row['usr']:8.3f} {row['n_atoms']:6d}"
        )
    print(f"\nWrote {out}")


if __name__ == "__main__":
    main()
