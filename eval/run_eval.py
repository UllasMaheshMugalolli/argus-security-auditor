"""CLI entrypoint for running Argus evaluation benchmark.

Usage::

    python -m eval.run_eval --output report.md
"""

from __future__ import annotations

import argparse
import sys
from eval.benchmark_dataset import create_sample_benchmark
from eval.harness import EvaluationHarness


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="Argus Security Evaluation Benchmark")
    parser.add_argument(
        "--dataset",
        type=str,
        default="",
        help="Path to JSON dataset file. If empty, uses default synthetic benchmark dataset.",
    )
    parser.add_argument(
        "--provider",
        type=str,
        default="mock",
        help="LLM provider for evaluation (default: mock).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="",
        help="Optional output markdown file path to save report.",
    )
    args = parser.parse_args()

    if args.dataset:
        from eval.benchmark_dataset import BenchmarkDataset
        dataset = BenchmarkDataset.load_from_file(args.dataset)
    else:
        dataset = create_sample_benchmark()

    print(f"Loaded benchmark dataset: '{dataset.name}' ({len(dataset.test_cases)} test cases)")

    harness = EvaluationHarness(dataset, provider_name=args.provider)
    metrics = harness.run_evaluation(run_verifications=True, run_fixes=True)

    report_md = metrics.to_markdown()
    print("\n" + report_md)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report_md)
        print(f"Report saved to {args.output}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
