# Suricata alerts in AI SOC Assistant

Wazuh remains the single ingestion source. When a Wazuh alert is tagged with
the `suricata` rule group and contains a decoded EVE alert, the assistant can
show the signature, endpoints and protocol, and display the rule action and
packet verdict separately when available. The AI request and downloadable
report omit raw EVE data and packet payloads for these alerts. The local raw
log view remains available to the analyst; do not share raw logs publicly.

## What the evidence supports

A signature matched at the sensor. Neither a match nor an `allowed` rule
action shows that a connection completed or that an endpoint was compromised.
Confirm the sensor and timestamp, inspect firewall or flow records for the
same connection, and check endpoint telemetry before assigning a disposition.
The AI summary is a draft; verify its claims against the evidence.

## Validation scope

The repository tests use synthetic Wazuh alerts with documentation-range IP
addresses. They exercise decoded EVE fields, what reaches the AI, and the
Markdown report. Live OPNsense forwarding into this homelab is a separate
validation step. A firewall syslog message is not necessarily a decoded EVE
alert, so inspect a real, redacted Wazuh record before claiming compatibility.

References: [Wazuh Network IDS integration](https://documentation.wazuh.com/current/proof-of-concept-guide/integrate-network-ids-suricata.html)
and [Suricata EVE JSON](https://docs.suricata.io/en/suricata-8.0.4/output/eve/eve-json-format.html).
