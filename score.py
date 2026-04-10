#!/usr/bin/env python3
"""
Analyze evaluation results from evaluate_hf.py.

Usage:
    python score.py                          # analyze evaluate_results.json
    python score.py evaluate_results.json    # analyze specific file
"""

import json
import sys
from collections import Counter


def analyze(filepath: str = "evaluate_results.json"):
    """Analyze evaluation results and print detailed metrics."""
    try:
        with open(filepath) as f:
            results = json.load(f)
    except FileNotFoundError:
        print(f"File not found: {filepath}")
        print("Run evaluate_hf.py first to generate results.")
        return

    n = len(results)
    if n == 0:
        print("No results to analyze.")
        return

    print(f"{'='*60}")
    print(f"  IRE-Env Generalization Analysis — {n} incidents")
    print(f"{'='*60}")

    # Accuracy metrics
    urg_correct = [r for r in results if r["correct"]["urgency"]]
    imp_correct = [r for r in results if r["correct"]["impact"]]
    cat_correct = [r for r in results if r["correct"]["category"]]
    grp_correct = [r for r in results if r["correct"]["assignment_group"]]
    all_correct = [r for r in results if all(r["correct"].values())]

    print(f"\n  ACCURACY:")
    print(f"    Urgency:          {len(urg_correct):3d}/{n}  ({len(urg_correct)/n:.1%})")
    print(f"    Impact:           {len(imp_correct):3d}/{n}  ({len(imp_correct)/n:.1%})")
    print(f"    Category:         {len(cat_correct):3d}/{n}  ({len(cat_correct)/n:.1%})")
    print(f"    Assignment Group: {len(grp_correct):3d}/{n}  ({len(grp_correct)/n:.1%})")
    print(f"    All Correct:      {len(all_correct):3d}/{n}  ({len(all_correct)/n:.1%})")

    # Within ±1 accuracy for ordinal fields
    urg_close = sum(1 for r in results if abs(r["predicted"]["urgency"] - r["actual"]["urgency"]) <= 1)
    imp_close = sum(1 for r in results if abs(r["predicted"]["impact"] - r["actual"]["impact"]) <= 1)

    print(f"\n  WITHIN ±1 (ordinal tolerance):")
    print(f"    Urgency ±1:       {urg_close:3d}/{n}  ({urg_close/n:.1%})")
    print(f"    Impact ±1:        {imp_close:3d}/{n}  ({imp_close/n:.1%})")

    # Confusion analysis for urgency
    print(f"\n  URGENCY CONFUSION:")
    for actual in [1, 2, 3]:
        subset = [r for r in results if r["actual"]["urgency"] == actual]
        if subset:
            preds = Counter(r["predicted"]["urgency"] for r in subset)
            pred_str = ", ".join(f"pred={k}:{v}" for k, v in sorted(preds.items()))
            acc = sum(1 for r in subset if r["correct"]["urgency"]) / len(subset)
            label = {1: "High", 2: "Medium", 3: "Low"}[actual]
            print(f"    Actual {actual} ({label:6s}): n={len(subset):3d}  acc={acc:.0%}  [{pred_str}]")

    # Category breakdown
    print(f"\n  CATEGORY BREAKDOWN:")
    cat_counts = Counter(r["actual"]["category"] for r in results)
    for cat, count in cat_counts.most_common(10):
        correct = sum(1 for r in results if r["actual"]["category"] == cat and r["correct"]["category"])
        acc = correct / count if count > 0 else 0
        print(f"    {cat:20s}: {correct:2d}/{count:2d}  ({acc:.0%})")

    # Error analysis — most common mistakes
    mistakes = [r for r in results if not all(r["correct"].values())]
    if mistakes:
        print(f"\n  SAMPLE MISTAKES ({min(5, len(mistakes))} of {len(mistakes)}):")
        for r in mistakes[:5]:
            desc = r["short_description"][:55]
            wrongs = [k for k, v in r["correct"].items() if not v]
            details = []
            for w in wrongs:
                details.append(f"{w}: pred={r['predicted'][w]} actual={r['actual'][w]}")
            print(f"    {r['id']}: {desc}")
            print(f"      Wrong: {'; '.join(details)}")

    # API errors
    api_errors = [r for r in results if "error" in r]
    if api_errors:
        print(f"\n  API ERRORS: {len(api_errors)}/{n}")
        for r in api_errors[:3]:
            print(f"    {r['id']}: {r.get('error', 'unknown')[:80]}")

    # Overall score (weighted average)
    weights = {"urgency": 0.25, "impact": 0.25, "category": 0.30, "assignment_group": 0.20}
    overall = sum(
        weights[k] * (sum(1 for r in results if r["correct"][k]) / n)
        for k in weights
    )
    print(f"\n  {'='*60}")
    print(f"  OVERALL WEIGHTED SCORE: {overall:.1%}")
    print(f"  {'='*60}")


if __name__ == "__main__":
    filepath = sys.argv[1] if len(sys.argv) > 1 else "evaluate_results.json"
    analyze(filepath)
