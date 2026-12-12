"""Read allowlisted EVE alert metadata from Wazuh-decoded events."""

from __future__ import annotations

from ipaddress import ip_address
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .models import Alert

EVIDENCE_LIMIT = (
    "A Suricata signature match alone does not establish compromise or whether "
    "the connection succeeded. The rule action is not the final packet verdict."
)


def is_suricata(alert: Alert) -> bool:
    """Use Wazuh's integration rule group, not text in the event."""
    return any(group.casefold() == "suricata" for group in alert.rule.groups)


def _value(data: dict, key: str):
    if key in data:
        return data[key]
    item = data
    for part in key.split("."):
        if not isinstance(item, dict):
            return None
        item = item.get(part)
    return item


def suricata_event_fields(alert: Alert) -> dict[str, str]:
    """Accept nested or dotted JSON keys; never extract packet contents."""
    data = alert.raw.get("data")
    if not is_suricata(alert) or not isinstance(data, dict):
        return {}
    if data.get("event_type") != "alert":
        return {}

    fields = {}
    for key in ("src_ip", "dest_ip"):
        value = data.get(key)
        if isinstance(value, str) and len(value) <= 64 and "%" not in value:
            try:
                fields[key] = str(ip_address(value))
            except ValueError:
                continue
    for key, maximum in (
        ("src_port", 65535), ("dest_port", 65535), ("alert.signature_id", 2**32 - 1),
    ):
        value = _value(data, key)
        if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 10:
            value = int(value)
        if type(value) is int and 0 <= value <= maximum:
            fields[key] = str(value)
    for key in ("proto", "app_proto", "alert.signature", "alert.category"):
        value = _value(data, key)
        if isinstance(value, str) and value.strip():
            fields[key] = " ".join(value[:400].split())
    for key, allowed in (
        ("alert.action", ("allowed", "blocked")),
        ("verdict.action", ("alert", "pass", "drop")),
    ):
        value = _value(data, key)
        if value in allowed:
            fields[key] = value
    return fields
