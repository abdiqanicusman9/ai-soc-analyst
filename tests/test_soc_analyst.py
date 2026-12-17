"""Tests run without network or API costs: the AI is replaced by a fake client."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from soc_analyst.cli import main
from soc_analyst.correlate import correlate, load_alerts
from soc_analyst.guardrails import scan_for_injection
from soc_analyst.models import Triage
from soc_analyst.triage import build_prompt, triage_incidents

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "alerts.json"


def fake_triage(verdict="false_positive", priority="P4"):
    return Triage(title="AI title", verdict=verdict, confidence="high", priority=priority,
                  summary="AI summary", attack_narrative="step 1", affected_entities=["host"],
                  mitre_techniques=["T1110.001"], recommended_actions=["do x"],
                  open_questions=["q?"], analyst_notes="notes")


class FakeClient:
    """Stands in for anthropic.Anthropic(); records prompts and returns a fixed triage."""

    def __init__(self, verdict="false_positive", priority="P4", stop_reason="end_turn"):
        self.calls = []
        self.messages = self
        self._verdict, self._priority, self._stop = verdict, priority, stop_reason

    def parse(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(stop_reason=self._stop,
                               parsed_output=fake_triage(self._verdict, self._priority),
                               usage=SimpleNamespace(input_tokens=1000, output_tokens=200))


@pytest.fixture(scope="module")
def incidents():
    return correlate(load_alerts(SAMPLE))


def by_host(incidents, host):
    return next(i for i in incidents if any(a.host == host for a in i.alerts))


# --------------------------------------------------------------------------- correlation

def test_alerts_are_grouped_into_three_incidents(incidents):
    assert len(incidents) == 3
    attack = incidents[0]
    # one attacker IP ties Linux, AWS and Windows together
    assert attack.sources == ["aws", "linux", "windows"]
    assert len(attack.alerts) == 22
    assert "203.0.113.50" in attack.entities["ips"]


def test_unrelated_root_login_is_its_own_incident(incidents):
    root = incidents[1]
    assert {a.rule_id for a in root.alerts} == {"DL-AWS-001", "DL-AWS-002"}


# --------------------------------------------------------------------------- prompt safety

def test_prompt_wraps_log_data_as_untrusted(incidents):
    prompt = build_prompt(incidents[0])
    assert prompt.count("<incident_data>") == 1 and prompt.rstrip().endswith("</incident_data>")


def test_injection_is_detected(incidents):
    inj = by_host(incidents, "WS02.corp.local")
    findings = scan_for_injection(inj)
    assert findings and "ignore" in findings[0]["match"].lower()
    assert scan_for_injection(incidents[1]) == []  # clean incident has no findings


# --------------------------------------------------------------------------- AI mode with guardrails

def test_ai_cannot_close_critical_incident(incidents):
    client = FakeClient(verdict="false_positive", priority="P4")
    result = triage_incidents([incidents[0]], client=client)[0]
    assert result.engine == "claude-opus-5-5"
    assert result.triage.verdict == "needs_investigation"      # overridden
    assert any("overridden" in n for n in result.guardrail_notes)
    assert client.calls[0]["model"] == "claude-opus-5-5"
    assert client.calls[0]["output_format"] is Triage


def test_injection_cannot_talk_the_ai_into_closing(incidents):
    inj = by_host(incidents, "WS02.corp.local")
    result = triage_incidents([inj], client=FakeClient(verdict="benign_true_positive", priority="P4"))[0]
    assert result.triage.verdict == "needs_investigation"
    assert result.triage.priority == "P2"


def test_ai_can_close_low_risk_incident(incidents):
    result = triage_incidents([incidents[1]], client=FakeClient(verdict="benign_true_positive", priority="P4"))[0]
    assert result.triage.verdict == "benign_true_positive"
    assert result.guardrail_notes == []
    assert result.usage == {"input_tokens": 1000, "output_tokens": 200}


def test_refusal_falls_back_to_offline(incidents):
    result = triage_incidents([incidents[1]], client=FakeClient(stop_reason="refusal"))[0]
    assert result.engine == "offline"
    assert "AI triage unavailable" in result.triage.analyst_notes


# --------------------------------------------------------------------------- offline mode and CLI

def test_offline_triage(incidents):
    results = triage_incidents(incidents, offline=True)
    assert [r.triage.verdict for r in results] == ["true_positive", "needs_investigation", "needs_investigation"]
    assert results[0].triage.priority == "P1"


def test_cli_end_to_end(tmp_path):
    out, reports, js = tmp_path / "q.html", tmp_path / "reports", tmp_path / "r.json"
    rc = main([str(SAMPLE), "--out", str(out), "--reports", str(reports), "--json", str(js)],
              client=FakeClient(verdict="true_positive", priority="P1"))
    assert rc == 0
    assert "Incident Queue" in out.read_text(encoding="utf-8")
    assert sorted(p.name for p in reports.iterdir()) == ["INC-001.md", "INC-002.md", "INC-003.md"]
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data[0]["engine"] == "claude-opus-5-5" and len(data) == 3
