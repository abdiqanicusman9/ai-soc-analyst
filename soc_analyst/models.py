"""Data models: alerts in, incidents grouped, AI triage out."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Literal

from pydantic import BaseModel, Field

LEVELS = ["informational", "low", "medium", "high", "critical"]


@dataclass
class Alert:
    """One alert from the SIEM (the JSON written by `detlab --json`)."""
    rule_id: str
    title: str
    level: str
    source: str
    first_seen: datetime
    last_seen: datetime
    description: str = ""
    techniques: list = field(default_factory=list)
    tactics: list = field(default_factory=list)
    count: int = 1
    user: str = ""
    src_ip: str = ""
    host: str = ""
    detail: str = ""
    evidence: list = field(default_factory=list)
    response: list = field(default_factory=list)
    falsepositives: list = field(default_factory=list)

    @property
    def rank(self) -> int:
        return LEVELS.index(self.level) if self.level in LEVELS else 0

    @classmethod
    def from_dict(cls, d: dict) -> "Alert":
        known = {k: d[k] for k in cls.__dataclass_fields__ if k in d}
        known["first_seen"] = datetime.fromisoformat(str(d["first_seen"]).replace("Z", "+00:00"))
        known["last_seen"] = datetime.fromisoformat(str(d.get("last_seen", d["first_seen"])).replace("Z", "+00:00"))
        return cls(**known)

    def to_prompt_dict(self) -> dict:
        return {
            "rule_id": self.rule_id, "title": self.title, "severity": self.level, "source": self.source,
            "time": self.first_seen.isoformat(), "event_count": self.count, "user": self.user,
            "src_ip": self.src_ip, "host": self.host, "detail": self.detail,
            "mitre": self.techniques, "evidence": self.evidence[:5],
        }


@dataclass
class Incident:
    id: str
    alerts: list

    @property
    def start(self) -> datetime:
        return min(a.first_seen for a in self.alerts)

    @property
    def end(self) -> datetime:
        return max(a.last_seen for a in self.alerts)

    @property
    def max_level(self) -> str:
        return max(self.alerts, key=lambda a: a.rank).level

    @property
    def sources(self) -> list:
        return sorted({a.source for a in self.alerts})

    @property
    def entities(self) -> dict:
        def vals(attr):
            return sorted({getattr(a, attr) for a in self.alerts if getattr(a, attr)})
        return {"ips": vals("src_ip"), "users": vals("user"), "hosts": vals("host")}

    @property
    def tactics(self) -> list:
        return sorted({t for a in self.alerts for t in a.tactics})

    @property
    def techniques(self) -> list:
        return sorted({t for a in self.alerts for t in a.techniques})


# --------------------------------------------------------------------------- AI output schema

class Triage(BaseModel):
    """What the AI analyst (or the offline analyst) decides about one incident."""
    title: str = Field(description="Short incident name, e.g. 'Linux-to-AWS-to-Windows intrusion from 203.0.113.50'")
    verdict: Literal["true_positive", "benign_true_positive", "false_positive", "needs_investigation"]
    confidence: Literal["low", "medium", "high"]
    priority: Literal["P1", "P2", "P3", "P4"] = Field(description="P1 = act now, P4 = low urgency")
    summary: str = Field(description="2-4 sentences a manager can understand")
    attack_narrative: str = Field(description="What happened, step by step, in time order")
    affected_entities: List[str] = Field(description="Hosts, users, IPs, cloud resources involved")
    mitre_techniques: List[str] = Field(description="ATT&CK technique IDs seen, e.g. T1110.001")
    recommended_actions: List[str] = Field(description="Ordered containment and recovery steps")
    open_questions: List[str] = Field(description="What a human analyst should check next")
    analyst_notes: str = Field(description="Reasoning for the verdict, including anything suspicious in the data itself")


@dataclass
class TriageResult:
    incident: Incident
    triage: Triage
    engine: str                      # "claude-opus-5-5" or "offline"
    guardrail_notes: list = field(default_factory=list)
    injection_findings: list = field(default_factory=list)
    usage: dict = field(default_factory=dict)
