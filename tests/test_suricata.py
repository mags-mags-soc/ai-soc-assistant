"""Check defensive triage with synthetic, non-operational Wazuh records."""

import json

import pytest

from dashboard.tables import event_fields
from soc.ai.prompts import build_user_prompt
from soc.ai.schemas import AIAnalysis
from soc.models import Alert
from soc.report.markdown_report import build_markdown_report
from soc.suricata import suricata_event_fields


@pytest.fixture
def record():
    return {
        "id": "synthetic-001",
        "timestamp": "2026-12-12T12:00:00Z",
        "rule": {"id": "86601", "level": 7, "groups": ["ids", "suricata"]},
        "data": {
            "event_type": "alert",
            "src_ip": "192.0.2.10",
            "src_port": 51000,
            "dest_ip": "2001:db8::20",
            "dest_port": "443",
            "proto": "TCP",
            "alert": {"signature_id": 1000001, "signature": "Synthetic match", "action": "allowed"},
            "verdict": {"action": "drop"},
            "payload_printable": "synthetic-marker-not-for-sharing",
        },
        "full_log": "synthetic-marker-not-for-sharing",
    }


def test_dashboard_prompt_and_report_show_the_same_evidence(record):
    alert = Alert.from_wazuh(record)
    fields = event_fields(alert)
    assert fields["src_ip"] == "192.0.2.10"
    assert fields["dest_ip"] == "2001:db8::20"
    assert fields["dest_port"] == "443"
    assert fields["alert.signature_id"] == "1000001"
    assert fields["alert.action"] == "allowed"
    assert fields["verdict.action"] == "drop"
    prompt = build_user_prompt(alert)
    context = json.loads(prompt.split("ALERT DATA:\n", 1)[1])
    assert context["event_data"] == fields
    assert "evidence_limit" in context
    assert "synthetic-marker-not-for-sharing" not in prompt

    analysis = AIAnalysis(
        summary="The sensor matched a synthetic signature.",
        risk_level="info",
        risk_assessment="No compromise established by this isolated observation.",
        investigation_steps=["Check related firewall telemetry."],
        false_positive_probability=0.5,
        confidence_score=50,
    )
    report = build_markdown_report(alert, analysis)
    assert json.loads(report.split("```json\n", 1)[1].split("\n```", 1)[0]) == fields
    assert "does not establish compromise" in report
    assert "synthetic-marker-not-for-sharing" not in report


def test_dotted_fields_and_invalid_values(record):
    record["data"] = {
        "event_type": "alert", "src_ip": "not-an-address", "dest_port": 65536,
        "src_port": True, "alert.action": "blocked", "alert.signature_id": "1000001",
    }
    assert suricata_event_fields(Alert.from_wazuh(record)) == {
        "alert.signature_id": "1000001", "alert.action": "blocked",
    }


@pytest.mark.parametrize("event_type,groups", [("flow", ["suricata"]), ("alert", ["other"])])
def test_unrelated_records_do_not_gain_suricata_evidence(record, event_type, groups):
    record["rule"]["groups"] = groups
    record["data"]["event_type"] = event_type
    assert not suricata_event_fields(Alert.from_wazuh(record))
