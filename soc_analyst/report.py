"""Outputs: an HTML incident queue and one Markdown incident report per incident.

The HTML is styled like a printed case log: paper background, ink text,
one accent colour per priority, monospace for anything that came from a log.
"""

from __future__ import annotations

import html
import re
from datetime import datetime, timezone

VERDICT_LABEL = {
    "true_positive": "Confirmed attack",
    "needs_investigation": "Needs a human",
    "benign_true_positive": "Authorized activity",
    "false_positive": "False alarm",
}
PRIORITY_INK = {"P1": "#a4161a", "P2": "#b5651d", "P3": "#7d6e1c", "P4": "#3d6b7a"}
LEVEL_INK = {"critical": "#a4161a", "high": "#b5651d", "medium": "#7d6e1c", "low": "#3d6b7a",
             "informational": "#77736a"}

CSS = """
:root{--paper:#f4f1ea;--ink:#23211d;--faint:#77736a;--rule:#d9d3c5;--mono:ui-monospace,"Cascadia Mono",Consolas,"Liberation Mono",monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.6 Charter,"Bitstream Charter","Sitka Text",Cambria,Georgia,serif}
main{max-width:960px;margin:0 auto;padding:48px 28px 80px}
.kicker{font:12px var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--faint)}
h1{font-size:40px;font-weight:600;margin:6px 0 4px;letter-spacing:-.01em}
.lede{color:var(--faint);margin:0 0 26px;max-width:640px}
.tally{font:13px var(--mono);border-top:2px solid var(--ink);border-bottom:1px solid var(--rule);padding:10px 0;margin-bottom:8px;display:flex;flex-wrap:wrap;gap:6px 28px}
.tally b{font-weight:700}
.case{display:grid;grid-template-columns:150px 1fr;gap:28px;border-bottom:1px solid var(--rule);padding:34px 0}
.side{font-family:var(--mono);font-size:12px;color:var(--faint)}
.side .id{color:var(--ink);font-size:13px;font-weight:700}
.side .pri{font-size:44px;line-height:1;font-weight:700;margin:10px 0 4px}
.side .v{color:var(--ink);font-weight:700}
.side .v:before{content:"";display:inline-block;width:8px;height:8px;margin-right:6px;background:currentColor;vertical-align:1px}
h2{font-size:22px;line-height:1.3;margin:0 0 6px;font-weight:600}
.meta{font:12px var(--mono);color:var(--faint);margin-bottom:14px}
.summary{font-size:17px;margin:0 0 6px}
h3{font:11px var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--faint);margin:26px 0 8px;font-weight:400}
.note{border-left:3px solid #b5651d;padding:2px 0 2px 14px;margin:16px 0;font-style:italic}
.note b{font-style:normal;font:11px var(--mono);letter-spacing:.1em;text-transform:uppercase;color:#b5651d;display:block}
.evidence{border:1.5px dashed #a4161a;padding:12px 14px;margin:16px 0;background:#fbf6f2}
.evidence b{font:11px var(--mono);letter-spacing:.1em;text-transform:uppercase;color:#a4161a}
.evidence q{display:block;font:13px var(--mono);margin-top:6px;quotes:none;word-break:break-word}
table{border-collapse:collapse;width:100%;font-size:14px}
td,th{padding:5px 10px 5px 0;vertical-align:top;text-align:left}
.tl td:first-child{font:12px var(--mono);color:var(--faint);white-space:nowrap;width:70px;padding-top:7px}
.tl td.src{font:11px var(--mono);text-transform:uppercase;color:var(--faint);width:64px;padding-top:8px}
.tl tr+tr td{border-top:1px dotted var(--rule)}
ol.steps{list-style:none;counter-reset:s;padding:0;margin:0}
ol.steps li{counter-increment:s;padding-left:38px;position:relative;margin:4px 0}
ol.steps li:before{content:counter(s,decimal-leading-zero);position:absolute;left:0;font:12px var(--mono);color:var(--faint);top:3px}
ul{margin:0;padding-left:18px}
.tags{font:12px var(--mono)}.tags span{display:inline-block;border:1px solid var(--rule);padding:0 6px;margin:0 6px 6px 0}
a{color:inherit;text-decoration-color:var(--faint);text-underline-offset:2px}
details{margin-top:20px;font-size:14px}summary{cursor:pointer;font:12px var(--mono);color:var(--faint)}
.raw th{font:11px var(--mono);text-transform:uppercase;color:var(--faint);border-bottom:1px solid var(--ink)}
.raw td{border-bottom:1px solid var(--rule);font-size:13px}.raw code{font:12px var(--mono);word-break:break-all}
footer{margin-top:36px;font:12px var(--mono);color:var(--faint)}
@media(max-width:720px){.case{grid-template-columns:1fr;gap:10px}.side .pri{font-size:30px}h1{font-size:30px}}
"""

_LINE = re.compile(r"^(\d\d:\d\d(?::\d\d)?)\s+(?:\[(\w+)\]\s+)?(.*)$")


def _e(v) -> str:
    return html.escape(str(v))


def _timeline(narrative: str) -> str:
    """Offline narratives are one event per line ('HH:MM:SS [src] text'); show them as a table.
    Free-form AI prose is shown as paragraphs."""
    lines = [l.strip() for l in narrative.splitlines() if l.strip()]
    parsed = [_LINE.match(l) for l in lines]
    if lines and all(parsed):
        rows = "".join(f"<tr><td>{_e(m[1][:5])}</td><td class='src'>{_e(m[2] or '')}</td><td>{_e(m[3])}</td></tr>"
                       for m in parsed)
        return f"<table class='tl'>{rows}</table>"
    return "".join(f"<p>{_e(l)}</p>" for l in lines)


def render_html(results, title="Incident Queue") -> str:
    n_alerts = sum(len(r.incident.alerts) for r in results)
    confirmed = sum(1 for r in results if r.triage.verdict == "true_positive")
    human = sum(1 for r in results if r.triage.verdict == "needs_investigation")
    engines = sorted({r.engine for r in results}) or ["-"]
    tokens = sum(r.usage.get("input_tokens", 0) + r.usage.get("output_tokens", 0) for r in results)
    day = min((r.incident.start for r in results), default=datetime.now(timezone.utc))
    now = datetime.now(timezone.utc).strftime("%d %b %Y %H:%M UTC")

    out = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' "
           f"content='width=device-width,initial-scale=1'><title>{_e(title)}</title><style>{CSS}</style></head><body><main>",
           f"<div class='kicker'>SOC case log · {day:%d %b %Y}</div><h1>{_e(title)}</h1>",
           f"<p class='lede'>Alerts from the detection lab, grouped into incidents and triaged "
           f"({_e(', '.join(engines))}). Highest priority first. Nothing here is closed without a person signing off.</p>"]
    tally = [f"<span><b>{n_alerts}</b> alerts in</span>", f"<span><b>{len(results)}</b> incidents out</span>",
             f"<span><b>{confirmed}</b> confirmed attack{'s' if confirmed != 1 else ''}</span>",
             f"<span><b>{human}</b> waiting on a human</span>"]
    if tokens:
        tally.append(f"<span><b>{tokens:,}</b> tokens</span>")
    out.append("<div class='tally'>" + "".join(tally) + "</div>")

    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    for r in sorted(results, key=lambda r: (order[r.triage.priority], r.incident.start)):
        t, inc = r.triage, r.incident
        ink = PRIORITY_INK[t.priority]
        out.append(f"<section class='case'><div class='side'><div class='id'>{_e(inc.id)}</div>"
                   f"<div class='pri' style='color:{ink}'>{_e(t.priority)}</div>"
                   f"<div class='v' style='color:{ink}'><span style='color:var(--ink)'>{_e(VERDICT_LABEL[t.verdict])}</span></div>"
                   f"<div>confidence: {_e(t.confidence)}</div><div>{len(inc.alerts)} alert{'s' if len(inc.alerts) != 1 else ''}</div>"
                   f"<div>by {_e(r.engine)}</div></div><div>")
        out.append(f"<h2>{_e(t.title)}</h2><div class='meta'>{inc.start:%d %b %H:%M} to {inc.end:%H:%M} UTC · "
                   f"{_e(' / '.join(inc.sources))}</div><p class='summary'>{_e(t.summary)}</p>")
        for note in r.guardrail_notes:
            out.append(f"<div class='note'><b>Guardrail</b>{_e(note)}</div>")
        for f in r.injection_findings:
            out.append(f"<div class='evidence'><b>Possible prompt injection · {_e(f['title'])}</b>"
                       f"<div>{_e(f['reason'].capitalize())}:</div><q>{_e(f['match'])}</q></div>")
        out.append(f"<h3>What happened</h3>{_timeline(t.attack_narrative)}")
        out.append("<h3>What to do</h3><ol class='steps'>" + "".join(f"<li>{_e(a)}</li>" for a in t.recommended_actions) + "</ol>")
        if t.open_questions:
            out.append("<h3>Still to check</h3><ul>" + "".join(f"<li>{_e(q)}</li>" for q in t.open_questions) + "</ul>")
        out.append("<h3>Involved</h3><div class='tags'>" + "".join(f"<span>{_e(x)}</span>" for x in t.affected_entities)
                   + "</div><h3>ATT&amp;CK</h3><div class='tags'>"
                   + "".join(f"<span><a href='https://attack.mitre.org/techniques/{_e(x.replace('.', '/'))}/' "
                             f"target='_blank' rel='noopener'>{_e(x)}</a></span>" for x in t.mitre_techniques) + "</div>")
        out.append(f"<h3>Notes</h3><p>{_e(t.analyst_notes)}</p>")
        rows = "".join(f"<tr><td>{a.first_seen:%H:%M:%S}</td><td style='color:{LEVEL_INK.get(a.level, '#77736a')}'>"
                       f"{_e(a.level)}</td><td>{_e(a.source)}</td><td>{_e(a.title)}</td><td><code>{_e(a.detail)}</code></td></tr>"
                       for a in inc.alerts)
        out.append(f"<details><summary>raw alerts ({len(inc.alerts)})</summary><table class='raw'><tr><th>Time</th>"
                   f"<th>Level</th><th>Source</th><th>Alert</th><th>Detail</th></tr>{rows}</table></details></div></section>")
    out.append(f"<footer>soc-analyst 1.0 · built {now} · verdicts are suggestions, a person makes the call</footer>"
               "</main></body></html>")
    return "".join(out)


def render_markdown(r) -> str:
    t, inc = r.triage, r.incident
    lines = [
        f"# {inc.id}: {t.title}", "",
        "| | |", "|---|---|",
        f"| **Verdict** | {VERDICT_LABEL[t.verdict]} |",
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
              "## What to do", ""] + [f"{i}. {a}" for i, a in enumerate(t.recommended_actions, 1)] + [""]
    lines += ["## Still to check", ""] + [f"- {q}" for q in t.open_questions] + [""]
    lines += ["## Involved", "", ", ".join(f"`{x}`" for x in t.affected_entities), "",
              "## MITRE ATT&CK", "", ", ".join(t.mitre_techniques), "",
              "## Notes", "", t.analyst_notes, "",
              "## Source alerts", "", "| Time (UTC) | Severity | Source | Alert | Detail |", "|---|---|---|---|---|"]
    lines += [f"| {a.first_seen:%H:%M:%S} | {a.level} | {a.source} | {a.title} | "
              f"{a.detail.replace('|', '/')[:100]} |" for a in inc.alerts]
    return "\n".join(lines) + "\n"
