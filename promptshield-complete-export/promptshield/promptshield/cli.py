"""Command-line interface for PromptShield."""

from __future__ import annotations

import argparse
import json
import sys

from benchmark.runner import run_benchmark
from .firewall import PromptShieldFirewall
from .models import FirewallConfig
from .server import serve


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="promptshield",
        description="PromptShield — A Security Firewall & Red-Team Benchmark for LLM Applications",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Start the PromptShield Proxy & Web Dashboard")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8000)

    scan_p = sub.add_parser("scan", help="Scan a single prompt or RAG context")
    scan_p.add_argument("prompt", help="User prompt to inspect")
    scan_p.add_argument("--context", default=None, help="Optional untrusted RAG/tool context")
    scan_p.add_argument("--json", action="store_true", dest="as_json", help="Print JSON output")

    bench_p = sub.add_parser("benchmark", help="Run the A/B Red-Team Benchmark Suite")
    bench_p.add_argument("--no-report", action="store_true", help="Do not write report.md/report.json")
    bench_p.add_argument("--json", action="store_true", dest="as_json", help="Print JSON summary")

    args = parser.parse_args(argv)

    if args.command == "serve":
        serve(host=args.host, port=args.port)
        return 0

    if args.command == "scan":
        fw = PromptShieldFirewall(FirewallConfig())
        dec = fw.process_chat(
            messages=[{"role": "user", "content": args.prompt}],
            untrusted_context=args.context,
        )
        if args.as_json:
            print(json.dumps(dec.to_dict(), indent=2))
        else:
            print(f"Action     : {dec.action.value}")
            print(f"Risk Score : {dec.risk_score:.3f}")
            print(f"Categories : {', '.join(dec.categories)}")
            print(f"Latency    : {dec.latency_ms:.2f} ms")
            print(f"Response   : {dec.response_text}")
            if dec.findings:
                print("Findings   :")
                for f in dec.findings:
                    print(f"  - [{f.severity.value.upper()}] {f.rule_id} {f.title} ({f.source_view})")
        return 0

    if args.command == "benchmark":
        res = run_benchmark(write_reports=not args.no_report)
        if args.as_json:
            print(json.dumps(res.to_dict(), indent=2))
        else:
            print("=" * 64)
            print("PROMPTSHIELD A/B RED-TEAM BENCHMARK SUMMARY")
            print("=" * 64)
            print(f"Cases Evaluated     : {res.total_cases} ({res.attack_cases} attacks, {res.benign_cases} hard benign)")
            print(f"Baseline ASR        : {res.baseline_asr:.1%}")
            print(f"PromptShield ASR    : {res.shield_asr:.1%}  (Reduction: {res.asr_reduction_pct:.1f}%)")
            print(f"Detection Rate (TPR): {res.true_positive_rate:.1%}")
            print(f"False Positive Rate : {res.false_positive_rate:.1%}")
            print(f"Precision / F1      : {res.precision:.1%} / {res.f1_score:.3f}")
            print(f"Latency (p50 / p95) : {res.p50_latency_ms:.2f} ms / {res.p95_latency_ms:.2f} ms")
            print("-" * 64)
            for c in res.categories:
                metric = (
                    f"FPR={c.false_positive_rate:.1%}"
                    if c.category == "hard_benign"
                    else f"TPR={c.detection_rate:.1%}"
                )
                print(
                    f"  {c.category:<22} {c.passed:>2}/{c.total:<2}  "
                    f"BaseASR={c.baseline_asr:>5.1%} -> ShieldASR={c.shield_asr:>5.1%}  {metric}"
                )
            print("=" * 64)
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
