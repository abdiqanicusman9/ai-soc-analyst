"""Outputs: an HTML incident queue and one Markdown incident report per incident."""

from __future__ import annotations

import html
from datetime import datetime, timezone

VERDICT_STYLE = {
    "true_positive": ("#ff4d6d", "True positive"),
    "needs_investigation": ("#f4c430", "Needs investigation"),
    "benign_true_positive": ("#4cc9f0", "Benign (authorized)"),
    "false_positive": ("#5bd68a", "False positive"),
}
PRIORITY_COLOR = {"P1": "#ff4d6d", "P2": "#ff8c42", "P3": "#f4c430", "P4": "#4cc9f0"}
LEVEL_COLOR = {"critical": "#ff4d6d", "high": "#ff8c42", "medium": "#f4c430", "low": "#4cc9f0",
               "informational": "#8d99ae"}

CSS = """
*{box-sizing:border-box}body{margin:0;background:#0b1220;color:#dbe4f3;font:14px/1.55 -apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 20px 60px}h1{margin:0;color:#fff;font-size:26px}
h2{color:#fff;font-size:17px;margin:0}h3{color:#c4d0e4;font-size:13px;text-transform:uppercase;letter-spacing:.6px;margin:18px 0 6px}
.sub{color:#8a9bb8;margin-top:4px}.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:22px 0}
.kpi{background:#121b2e;border:1px solid #1f2b45;border-radius:10px;padding:14px 16px}.kpi b{display:block;font-size:28px;color:#fff}
.kpi span{color:#8a9bb8;font-size:12px;text-transform:uppercase;letter-spacing:.6px}
.inc{background:#121b2e;border:1px solid #1f2b45;border-left:5px solid var(--c);border-radius:10px;padding:18px 20px;margin:16px 0}
.head{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.tag{padding:2px 9px;border-radius:10px;font-size:11px;font-weight:700;color:#0b1220}
.ghost{background:#1f2b45;color:#c4d0e4}.muted{color:#8a9bb8}.summary{font-size:15px;color:#fff;margin:12px 0 4px}
pre{white-space:pre-wrap;background:#0b1220;border:1px solid #1f2b45;border-radius:8px;padding:12px;font:12px/1.6 Consolas,monospace;color:#c4d0e4;margin:0}
ol,ul{margin:4px 0;padding-left:22px}.warn{background:#2b2410;border:1px solid #6b5a1a;color:#ffe08a;border-radius:8px;padding:10px 12px;margin-top:12px}
.danger{background:#2a1420;border:1px solid #7a2a3d;color:#ffb3c1;border-radius:8px;padding:10px 12px;margin-top:12px}
details{margin-top:12px}summary{cursor:pointer;color:#7fb8ff}table{width:100%;border-collapse:collapse;font-size:12px;margin-top:8px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #1f2b45;vertical-align:top}th{color:#8a9bb8}
code{font-family:Consolas,monospace;color:#c4d0e4;word-break:break-all}.chips span{display:inline-block;background:#1f2b45;border-radius:4px;padding:1px 7px;margin:2px 4px 2px 0;font-size:12px}
a{color:#7fb8ff}footer{margin-top:40px;color:#5d6d8a;font-size:12px}
"""


def _e(v) -> str:
    return html.escape(str(v))


def _tag(text, color) -> str:
    return f"<span class='tag' style='background:{color}'>{_e(text)}</span>"


def render_html(results, title="AI SOC Analyst: Incident Queue") -> str:
    n_alerts = sum(len(r.incident.alerts) for r in results)
    tp = sum(1 for r in results if r.triage.verdict == "true_positive")
    p1 = sum(1 for r in results if r.triage.priority == "P1")
    engines = sorted({r.engine for r in results}) or ["-"]
    tokens = sum(r.usage.get("input_tokens", 0) + r.usage.get("output_tokens", 0) for r in results)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    out = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
           f"content='width=device-width,initial-scale=1'><title>{_e(title)}</title><style>{CSS}</style></head><body><main>",
           f"<h1>🤖 {_e(title)}</h1><div class='sub'>Triaged by {_e(', '.join(engines))} · generated {now}</div>"]
    kpis = [(n_alerts, "alerts in"), (len(results), "incidents out"), (tp, "true positives"), (p1, "P1 incidents"),
            (f"{n_alerts / max(len(results), 1):.0f}x", "noise reduction")]
    if tokens:
        kpis.append((f"{tokens:,}", "AI tokens used"))
    out.append("<div class='kpis'>" + "".join(f"<div class='kpi'><b>{_e(v)}</b><span>{_e(k)}</span></div>"
                                                for v, k in kpis) + "</div>")

    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    for r in sorted(results, key=lambda r: (order[r.triage.priority], r.incident.start)):
        t, inc = r.triage, r.incident
        vcolor, vlabel = VERDICT_STYLE[t.verdict]
        out.append(f"<div class='inc' style='--c:{PRIORITY_COLOR[t.priority]}'><div class='head'>"
                   f"{_tag(t.priority, PRIORITY_COLOR[t.priority])}{_tag(vlabel, vcolor)}"
                   f"<span class='tag ghost'>confidence: {_e(t.confidence)}</span>"
                   f"<h2>{_e(inc.id)} · {_e(t.title)}</h2></div>"
                   f"<div class='muted'>{inc.start:%Y-%m-%d %H:%M} to {inc.end:%H:%M} UTC · {len(inc.alerts)} alerts · "
                   f"{_e(', '.join(inc.sources))} · triaged by {_e(r.engine)}</div>"
                   f"<p class='summary'>{_e(t.summary)}</p>")
        for note in r.guardrail_notes:
            out.append(f"<div class='warn'>🛡️ Guardrail: {_e(note)}</div>")
        if r.injection_findings:
            items = "".join(f"<li><b>{_e(f['title'])}</b>: {_e(f['reason'])}: <code>{_e(f['match'])}</code></li>"
                            for f in r.injection_findings)
            out.append(f"<div class='danger'>⚠️ Possible prompt injection in the log data:<ul>{items}</ul></div>")
        out.append(f"<h3>What happened</h3><pre>{_e(t.attack_narrative)}</pre>")
        out.append("<h3>Recommended actions</h3><ol>" + "".join(f"<li>{_e(a)}</li>" for a in t.recommended_actions) + "</ol>")
        if t.open_questions:
            out.append("<h3>Questions for the analyst</h3><ul>" + "".join(f"<li>{_e(q)}</li>" for q in t.open_questions) + "</ul>")
        out.append("<h3>Affected</h3><div class='chips'>" + "".join(f"<span>{_e(x)}</span>" for x in t.affected_entities)
                   + "</div><h3>MITRE ATT&amp;CK</h3><div class='chips'>"
                   + "".join(f"<span><a href='https://attack.mitre.org/techniques/{_e(x.replace('.', '/'))}/' "
                             f"target='_blank' rel='noopener'>{_e(x)}</a></span>" for x in t.mitre_techniques) + "</div>")
        out.append(f"<h3>Analyst notes</h3><p>{_e(t.analyst_notes)}</p>")
        rows = "".join(f"<tr><td>{a.first_seen:%H:%M:%S}</td><td>{_tag(a.level, LEVEL_COLOR.get(a.level, '#8d99ae'))}</td>"
                       f"<td>{_e(a.source)}</td><td>{_e(a.title)}</td><td><code>{_e(a.detail)}</code></td></tr>"
                       for a in inc.alerts)
        out.append(f"<details><summary>Show the {len(inc.alerts)} source alerts</summary><table><tr><th>Time</th>"
                   f"<th>Severity</th><th>Source</th><th>Alert</th><th>Detail</th></tr>{rows}</table></details></div>")
    out.append("<footer>AI SOC Analyst · AI output is a recommendation; a human makes the final call. "
               "Guardrails stop the AI from closing critical incidents on its own.</footer></main></body></html>")
    return "".join(out)


def render_markdown(r) -> str:
    t, inc = r.triage, r.incident
    lines = [
        f"# {inc.id}: {t.title}", "",
        "| | |", "|---|---|",
        f"| **Verdict** | {VERDICT_STYLE[t.verdict][1]} |",
        f"| **Priority** | {t.priority} |",
        f"| **Confidence** | {t.confidence} |",
        f"| **Time window** | {inc.start:%Y-%m-%d %H:%M} to {inc.end:%Y-%m-%d %H:%M} UTC |",
        f"| **Log sources** | {', '.join(inc.sources)} |",
        f"| **Alerts** | {len(inc.alerts)} |",
        f"| **Triaged by** | {r.engine} |", "",
        "## Summary", "", t.summary, "",
    ]
    if r.guardrail_notes:
        lines += ["## Guardrail notes", ""] + [f"- {n}" for n in r.guardrail_notes] + [""]
    if r.injection_findings:
        lines += ["## Possible prompt injection in log data", ""] + [
            f"- **{f['title']}**: {f['reason']} (`{f['match']}`)" for f in r.injection_findings] + [""]
    lines += ["## What happened", "", "```", t.attack_narrative, "```", "",
              "## Recommended actions", ""] + [f"{i}. {a}" for i, a in enumerate(t.recommended_actions, 1)] + [""]
    lines += ["## Questions for the analyst", ""] + [f"- {q}" for q in t.open_questions] + [""]
    lines += ["## Affected entities", "", ", ".join(f"`{x}`" for x in t.affected_entities), "",
              "## MITRE ATT&CK", "", ", ".join(t.mitre_techniques), "",
              "## Analyst notes", "", t.analyst_notes, "",
              "## Source alerts", "", "| Time (UTC) | Severity | Source | Alert | Detail |", "|---|---|---|---|---|"]
    lines += [f"| {a.first_seen:%H:%M:%S} | {a.level} | {a.source} | {a.title} | "
              f"{a.detail.replace('|', '/')[:100]} |" for a in inc.alerts]
    return "\n".join(lines) + "\n"
