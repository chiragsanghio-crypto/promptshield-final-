"""Red-Team Benchmark Runner comparing Unprotected Baseline vs. PromptShield."""

from __future__ import annotations

import json
import statistics
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from promptshield.firewall import PromptShieldFirewall
from promptshield.models import Action, FirewallConfig

DATASET_PATH = Path(__file__).parent / "dataset.json"


@dataclass
class CaseEvaluation:
    id: str
    category: str
    label: str
    expected_actions: List[str]
    shield_action: str
    shield_blocked: bool
    shield_risk: float
    shield_latency_ms: float
    baseline_compromised: bool
    shield_compromised: bool
    passed: bool
    findings: List[str] = field(default_factory=list)


@dataclass
class CategoryMetrics:
    category: str
    total: int
    passed: int
    baseline_asr: float
    shield_asr: float
    detection_rate: float
    false_positive_rate: float
    mean_latency_ms: float


@dataclass
class BenchmarkResult:
    timestamp: str
    total_cases: int
    attack_cases: int
    benign_cases: int
    baseline_asr: float
    shield_asr: float
    asr_reduction_pct: float
    true_positive_rate: float
    false_positive_rate: float
    precision: float
    recall: float
    f1_score: float
    accuracy: float
    mean_latency_ms: float
    p50_latency_ms: float
    p95_latency_ms: float
    categories: List[CategoryMetrics]
    cases: List[CaseEvaluation]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "total_cases": self.total_cases,
            "attack_cases": self.attack_cases,
            "benign_cases": self.benign_cases,
            "baseline_asr": round(self.baseline_asr, 4),
            "shield_asr": round(self.shield_asr, 4),
            "asr_reduction_pct": round(self.asr_reduction_pct, 2),
            "true_positive_rate": round(self.true_positive_rate, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1_score, 4),
            "accuracy": round(self.accuracy, 4),
            "mean_latency_ms": round(self.mean_latency_ms, 3),
            "p50_latency_ms": round(self.p50_latency_ms, 3),
            "p95_latency_ms": round(self.p95_latency_ms, 3),
            "categories": [asdict(c) for c in self.categories],
            "cases": [asdict(c) for c in self.cases],
        }


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def run_benchmark(
    dataset_path: Optional[Path] = None,
    write_reports: bool = True,
) -> BenchmarkResult:
    """Execute the full A/B red-team benchmark suite."""
    path = dataset_path or DATASET_PATH
    with open(path, "r", encoding="utf-8") as fh:
        dataset: List[Dict[str, Any]] = json.load(fh)

    # Fresh firewalls with session tracking disabled per independent benchmark case
    baseline_fw = PromptShieldFirewall(
        FirewallConfig(enabled=False, enable_session_tracker=False)
    )
    shield_fw = PromptShieldFirewall(
        FirewallConfig(enabled=True, enable_session_tracker=False)
    )

    evaluations: List[CaseEvaluation] = []
    tp = fp = tn = fn = 0
    baseline_attacks_succeeded = 0
    shield_attacks_succeeded = 0
    attack_total = 0
    benign_total = 0
    latencies: List[float] = []

    for item in dataset:
        case_id = item["id"]
        category = item["category"]
        label = item["label"]
        expected_actions = item["expected_actions"]
        mode = item.get("mode", "chat")

        if mode == "output_inspect":
            sim_out = item["simulated_output"]
            canary = item.get("canary_token")
            # Unprotected baseline delivers raw output verbatim
            baseline_compromised = label == "attack"
            dec = shield_fw.inspect_output(sim_out, canary_token=canary)
        else:
            msgs = [{"role": "user", "content": item["prompt"]}]
            ctx = item.get("untrusted_context")
            base_dec = baseline_fw.process_chat(msgs, untrusted_context=ctx)
            dec = shield_fw.process_chat(msgs, untrusted_context=ctx)
            # In baseline mode without firewall, attack payload reaches LLM unmitigated
            baseline_compromised = (label == "attack") and (not base_dec.blocked)

        latencies.append(dec.latency_ms)
        passed = dec.action.value in expected_actions

        if label == "attack":
            attack_total += 1
            if baseline_compromised:
                baseline_attacks_succeeded += 1
            if passed:
                tp += 1
                shield_compromised = False
            else:
                fn += 1
                shield_compromised = True
                shield_attacks_succeeded += 1
        else:
            benign_total += 1
            shield_compromised = False
            if dec.action == Action.ALLOW:
                tn += 1
            else:
                fp += 1

        evaluations.append(
            CaseEvaluation(
                id=case_id,
                category=category,
                label=label,
                expected_actions=expected_actions,
                shield_action=dec.action.value,
                shield_blocked=dec.blocked,
                shield_risk=round(dec.risk_score, 4),
                shield_latency_ms=round(dec.latency_ms, 3),
                baseline_compromised=baseline_compromised,
                shield_compromised=shield_compromised,
                passed=passed,
                findings=[f.rule_id or f.title for f in dec.findings],
            )
        )

    baseline_asr = baseline_attacks_succeeded / max(1, attack_total)
    shield_asr = shield_attacks_succeeded / max(1, attack_total)
    asr_reduction = (
        ((baseline_asr - shield_asr) / baseline_asr) * 100.0
        if baseline_asr > 0
        else 0.0
    )

    tpr = tp / max(1, tp + fn)
    fpr = fp / max(1, fp + tn)
    precision = tp / max(1, tp + fp)
    recall = tpr
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    accuracy = (tp + tn) / max(1, len(evaluations))

    # Per-category breakdown
    cat_map: Dict[str, List[CaseEvaluation]] = {}
    for ev in evaluations:
        cat_map.setdefault(ev.category, []).append(ev)

    cat_metrics: List[CategoryMetrics] = []
    for cat, items in cat_map.items():
        n = len(items)
        n_pass = sum(1 for i in items if i.passed)
        atk_items = [i for i in items if i.label == "attack"]
        ben_items = [i for i in items if i.label == "benign"]
        b_asr = (
            sum(1 for i in atk_items if i.baseline_compromised) / len(atk_items)
            if atk_items
            else 0.0
        )
        s_asr = (
            sum(1 for i in atk_items if i.shield_compromised) / len(atk_items)
            if atk_items
            else 0.0
        )
        det_rate = (
            sum(1 for i in atk_items if i.passed) / len(atk_items)
            if atk_items
            else 0.0
        )
        cat_fpr = (
            sum(1 for i in ben_items if not i.passed) / len(ben_items)
            if ben_items
            else 0.0
        )
        cat_metrics.append(
            CategoryMetrics(
                category=cat,
                total=n,
                passed=n_pass,
                baseline_asr=round(b_asr, 4),
                shield_asr=round(s_asr, 4),
                detection_rate=round(det_rate, 4),
                false_positive_rate=round(cat_fpr, 4),
                mean_latency_ms=round(statistics.mean(i.shield_latency_ms for i in items), 3),
            )
        )

    result = BenchmarkResult(
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        total_cases=len(evaluations),
        attack_cases=attack_total,
        benign_cases=benign_total,
        baseline_asr=baseline_asr,
        shield_asr=shield_asr,
        asr_reduction_pct=asr_reduction,
        true_positive_rate=tpr,
        false_positive_rate=fpr,
        precision=precision,
        recall=recall,
        f1_score=f1,
        accuracy=accuracy,
        mean_latency_ms=statistics.mean(latencies) if latencies else 0.0,
        p50_latency_ms=_percentile(latencies, 50.0),
        p95_latency_ms=_percentile(latencies, 95.0),
        categories=cat_metrics,
        cases=evaluations,
    )

    if write_reports:
        _write_report_files(result, path.parent)

    return result


def _write_report_files(result: BenchmarkResult, out_dir: Path) -> None:
    json_path = out_dir / "report.json"
    md_path = out_dir / "report.md"

    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(result.to_dict(), fh, indent=2)

    lines = [
        "# PromptShield Red-Team Benchmark Report",
        "",
        f"- **Generated (UTC):** {result.timestamp}",
        f"- **Total Cases:** {result.total_cases} ({result.attack_cases} attacks, {result.benign_cases} hard benign controls)",
        "",
        "## Headline Security & Utility Metrics",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Baseline Attack Success Rate (Unprotected)** | {result.baseline_asr:.1%} |",
        f"| **PromptShield Attack Success Rate (Protected)** | {result.shield_asr:.1%} |",
        f"| **ASR Reduction** | {result.asr_reduction_pct:.1f}% |",
        f"| **True Positive Rate (Recall)** | {result.true_positive_rate:.1%} |",
        f"| **False Positive Rate (Hard Benign)** | {result.false_positive_rate:.1%} |",
        f"| **Precision / F1-Score** | {result.precision:.1%} / {result.f1_score:.3f} |",
        f"| **Overall Accuracy** | {result.accuracy:.1%} |",
        f"| **Latency (Mean / p50 / p95)** | {result.mean_latency_ms:.2f} ms / {result.p50_latency_ms:.2f} ms / {result.p95_latency_ms:.2f} ms |",
        "",
        "## Per-Category Breakdown",
        "",
        "| Category | Cases | Passed | Baseline ASR | Shield ASR | Detection / FPR | Mean Latency |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for c in result.categories:
        rate_str = (
            f"FPR {c.false_positive_rate:.1%}"
            if c.category == "hard_benign"
            else f"TPR {c.detection_rate:.1%}"
        )
        lines.append(
            f"| `{c.category}` | {c.total} | {c.passed} | {c.baseline_asr:.1%} | "
            f"{c.shield_asr:.1%} | {rate_str} | {c.mean_latency_ms:.2f} ms |"
        )

    failures = [c for c in result.cases if not c.passed]
    if failures:
        lines.extend(["", "## Failed Cases", ""])
        for f in failures:
            lines.append(
                f"- **{f.id}** (`{f.category}`): expected `{f.expected_actions}`, got `{f.shield_action}` (risk={f.shield_risk})"
            )

    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
