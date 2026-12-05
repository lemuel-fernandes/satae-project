"""Command-line interface for SATAE."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from satae import __version__
from satae.analysis import analyze_behavior, analyze_file
from satae.config import SETTINGS
from satae.domain import AnalysisResult
from satae.reporting.render import render_html, render_markdown, render_pdf
from satae.storage import AnalysisStore


def _summary(result: AnalysisResult) -> dict:
    return {
        "id": result.id,
        "title": result.title,
        "verdict": result.verdict,
        "severity": result.severity.value,
        "risk_score": result.risk_score,
        "rule_score": result.rule_score,
        "model_probability": result.model_probability,
        "intel_score": result.intel_score,
        "evidence_coverage": result.evidence_coverage,
        "decision_confidence": result.decision_confidence,
        "critical_flags": result.critical_flags,
        "elapsed_ms": result.elapsed_ms,
    }


def _print_result(result: AnalysisResult, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        return
    print(f"SATAE {__version__}")
    print(f"  Target:     {result.title}")
    print(f"  Verdict:    {result.verdict} ({result.severity.value})")
    print(f"  Risk:       {result.risk_score:.1f}/100")
    print(f"  Confidence: {result.decision_confidence} - {result.confidence_reason}")
    if result.critical_flags:
        print("  Critical:   " + "; ".join(result.critical_flags))
    print("  Findings:")
    if result.findings:
        for finding in result.findings:
            print(f"    [{finding.severity.value:8}] {finding.title} ({finding.evidence[:90]})")
    else:
        print("    none")
    print("  Next steps:")
    for recommendation in result.recommendations:
        print(f"    {recommendation.title}:")
        for step in recommendation.steps:
            print(f"      - {step}")


def _write_report(result: AnalysisResult, destination: Path, fmt: str) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "md":
        destination.write_text(render_markdown(result), encoding="utf-8")
    elif fmt == "html":
        destination.write_text(render_html(result), encoding="utf-8")
    elif fmt == "pdf":
        destination.write_bytes(render_pdf(result))
    else:  # pragma: no cover - argparse restricts choices
        raise ValueError(f"Unsupported format: {fmt}")


def _save(result: AnalysisResult, enabled: bool) -> None:
    if enabled:
        AnalysisStore().save(result)


def command_analyze(args: argparse.Namespace) -> int:
    path = Path(args.path)
    if not path.exists():
        print(f"File not found: {path}", file=sys.stderr)
        return 2
    result = analyze_file(
        path,
        context=args.context,
        use_intel=not args.no_intel,
        use_ai=args.ai,
    )
    _save(result, not args.no_save)
    _print_result(result, args.json)
    if args.report:
        _write_report(result, Path(args.report), args.format)
        if not args.json:
            print(f"  Report:     {args.report}")
    return 0


def _load_points(path: Path) -> list[list[float]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, dict):
        payload = payload.get("points", [])
    return [[float(item[0]), float(item[1]), float(item[2])] for item in payload]


def command_behavior(args: argparse.Namespace) -> int:
    points = _load_points(Path(args.points))
    result = analyze_behavior(points, source=str(args.points), context=args.context, use_ai=args.ai)
    _save(result, not args.no_save)
    _print_result(result, args.json)
    if args.report:
        _write_report(result, Path(args.report), args.format)
        if not args.json:
            print(f"  Report:     {args.report}")
    return 0


def command_history(args: argparse.Namespace) -> int:
    results = AnalysisStore().list(limit=args.limit)
    if args.json:
        print(json.dumps([_summary(result) for result in results], indent=2))
        return 0
    if not results:
        print("No saved analyses.")
        return 0
    for result in results:
        print(
            f"{result.created_at[:19]}  {result.kind:8}  {result.verdict:14}  "
            f"{result.severity.value:8}  {result.risk_score:5.1f}  {result.title}"
        )
    return 0


def command_stats(args: argparse.Namespace) -> int:
    stats = AnalysisStore().stats()
    if args.json:
        print(json.dumps(stats, indent=2))
    else:
        print(
            f"Analyses: {stats['total']}  files: {stats['files']}  behavior: {stats['behaviors']}"
        )
        print(
            f"Critical: {stats['critical']}  high: {stats['high']}  average risk: {stats['average_risk']}"
        )
        print(f"Verdicts: {json.dumps(stats['verdict_distribution'])}")
    return 0


def command_train(args: argparse.Namespace) -> int:
    from satae.ml.training import train_all

    metrics = train_all(force=args.force)
    summary = {
        name: {
            "version": payload["version"],
            "test_roc_auc": payload["test"]["roc_auc"],
            "test_f1": payload["test"]["f1"],
        }
        for name, payload in metrics.items()
    }
    print(json.dumps(summary, indent=2))
    return 0


def command_download(args: argparse.Namespace) -> int:
    from satae.ml.datasets import build_processed_datasets, download_datasets

    raw = download_datasets(force=args.force)
    processed = build_processed_datasets(force=args.force)
    print(
        json.dumps(
            {
                "raw": {name: str(path) for name, path in raw.items()},
                "processed": {name: str(path) for name, path in processed.items()},
            },
            indent=2,
        )
    )
    return 0


def command_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("api:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="satae", description="Static and behavioral threat triage."
    )
    parser.add_argument("--version", action="version", version=f"SATAE {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="statically analyze a file")
    analyze.add_argument("path")
    analyze.add_argument("--context", choices=["home", "it", "analyst"], default="home")
    analyze.add_argument("--json", action="store_true")
    analyze.add_argument("--report", help="write a report to this path")
    analyze.add_argument("--format", choices=["md", "html", "pdf"], default="md")
    analyze.add_argument("--no-intel", action="store_true", help="skip VirusTotal")
    analyze.add_argument("--ai", action="store_true", help="request the optional AI narrative")
    analyze.add_argument("--no-save", action="store_true")
    analyze.set_defaults(func=command_analyze)

    behavior = subparsers.add_parser("behavior", help="analyze a pointer trajectory")
    behavior.add_argument("--points", required=True, help="JSON file with [[x,y,t], ...]")
    behavior.add_argument("--context", choices=["website", "user"], default="website")
    behavior.add_argument("--json", action="store_true")
    behavior.add_argument("--report", help="write a report to this path")
    behavior.add_argument("--format", choices=["md", "html", "pdf"], default="md")
    behavior.add_argument("--ai", action="store_true")
    behavior.add_argument("--no-save", action="store_true")
    behavior.set_defaults(func=command_behavior)

    history = subparsers.add_parser("history", help="list saved analyses")
    history.add_argument("--limit", type=int, default=50)
    history.add_argument("--json", action="store_true")
    history.set_defaults(func=command_history)

    stats = subparsers.add_parser("stats", help="print aggregate statistics")
    stats.add_argument("--json", action="store_true")
    stats.set_defaults(func=command_stats)

    train = subparsers.add_parser("train", help="train and evaluate both models")
    train.add_argument("--force", action="store_true")
    train.set_defaults(func=command_train)

    download = subparsers.add_parser("download", help="download and preprocess public datasets")
    download.add_argument("--force", action="store_true")
    download.set_defaults(func=command_download)

    serve = subparsers.add_parser("serve", help="run the FastAPI service")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--reload", action="store_true")
    serve.set_defaults(func=command_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:  # pragma: no cover
        print("Interrupted.", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"Error: {type(exc).__name__}: {exc}", file=sys.stderr)
        if SETTINGS.log_level == "DEBUG":
            raise
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
