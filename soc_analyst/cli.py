"""Command line: python -m soc_analyst samples/alerts.json [--offline]"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .correlate import correlate, load_alerts
from .report import render_html, render_markdown
from .triage import DEFAULT_MODEL, triage_incidents


def make_client():
    import anthropic
    return anthropic.Anthropic()


def main(argv=None, client=None) -> int:
    p = argparse.ArgumentParser(prog="soc-analyst",
                                description="Group SIEM alerts into incidents and triage them with Claude.")
    p.add_argument("alerts", help="alerts JSON file (for example from `detlab --json alerts.json`)")
    p.add_argument("--offline", action="store_true", help="rule-based triage, no AI and no cost")
    p.add_argument("--model", default=DEFAULT_MODEL, help=f"Claude model (default {DEFAULT_MODEL})")
    p.add_argument("--window", type=float, default=2.0, help="hours between alerts to link them (default 2)")
    p.add_argument("--out", default="incidents.html", help="HTML incident queue (default incidents.html)")
    p.add_argument("--reports", default="reports", help="folder for Markdown incident reports")
    p.add_argument("--json", dest="json_out", help="also write triage results as JSON")
    args = p.parse_args(argv)

    if not Path(args.alerts).exists():
        print(f"error: {args.alerts} not found", file=sys.stderr)
        return 2

    from datetime import timedelta
    alerts = load_alerts(args.alerts)
    incidents = correlate(alerts, timedelta(hours=args.window))
    print(f"{len(alerts)} alerts grouped into {len(incidents)} incidents")

    if not args.offline and client is None:
        try:
            client = make_client()
        except ImportError:
            print("error: the 'anthropic' package is missing; pip install anthropic, or use --offline", file=sys.stderr)
            return 2

    def progress(r):
        t = r.triage
        flags = " [guardrail]" if r.guardrail_notes else ""
        print(f"  {r.incident.id}  {t.priority}  {t.verdict:<20} {t.title}{flags}")

    try:
        results = triage_incidents(incidents, client=client, model=args.model,
                                   offline=args.offline, on_progress=progress)
    except Exception as exc:  # anthropic errors: auth, network, rate limit
        name = type(exc).__name__
        if name in ("AuthenticationError", "PermissionDeniedError"):
            print("error: no working Claude credentials. Sign in with `ant auth login` "
                  "(or set ANTHROPIC_API_KEY), or run with --offline.", file=sys.stderr)
        else:
            print(f"error: AI triage failed ({name}: {exc}). Try again or use --offline.", file=sys.stderr)
        return 1

    Path(args.out).write_text(render_html(results), encoding="utf-8")
    reports = Path(args.reports)
    reports.mkdir(parents=True, exist_ok=True)
    for r in results:
        (reports / f"{r.incident.id}.md").write_text(render_markdown(r), encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps([{
            "incident": r.incident.id, "engine": r.engine, "triage": r.triage.model_dump(),
            "guardrail_notes": r.guardrail_notes, "injection_findings": r.injection_findings,
            "alerts": [a.rule_id for a in r.incident.alerts], "usage": r.usage,
        } for r in results], indent=2), encoding="utf-8")

    tokens = sum(sum(r.usage.values()) for r in results)
    print(f"Incident queue written to {args.out}; reports in {reports}/"
          + (f" ({tokens:,} tokens used)" if tokens else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
