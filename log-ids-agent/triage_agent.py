"""
Log-Based IDS Triage Agent
---------------------------
Reads security alerts (from a log parser / detection engine) and uses
Claude to triage each one: assign a severity, explain the reasoning,
and recommend an action. Output is structured JSON so it can feed
straight into a dashboard, a ticketing system, or a report.

This is the "agent harness" pattern: give the model raw signals,
have it reason about severity/business impact, and produce an
actionable, structured decision — not just a chat reply.

Usage:
    # With a real Claude API key (live mode):
    export ANTHROPIC_API_KEY=your_key_here
    python triage_agent.py sample_alerts.json

    # Without a key (free, offline mock mode — auto-detected):
    python triage_agent.py sample_alerts.json

In mock mode, no API calls are made and nothing is billed. A small
rule-based stand-in produces triage decisions in the exact same JSON
shape the real Claude call would return, so the rest of the pipeline
(parsing, output format, summary printout) is fully exercised and
testable for $0. Swap in a real ANTHROPIC_API_KEY at any time — no
code changes needed — to get real LLM reasoning instead of the rules.
"""

import json
import os
import sys

MOCK_MODE = "ANTHROPIC_API_KEY" not in os.environ

if not MOCK_MODE:
    from anthropic import Anthropic 
    client = Anthropic()  # reads ANTHROPIC_API_KEY from the environment

TRIAGE_SYSTEM_PROMPT = """You are a security triage assistant embedded in a \
log-based intrusion detection pipeline. For each alert you receive, call \
the submit_triage tool exactly once with your decision."""

# Real tool-calling schema — Claude is given this tool definition and must
# call it with arguments matching this JSON schema, rather than being asked
# to freeform-write JSON in a text reply. This is the structured tool-use
# pattern the role description means by "tool-use patterns / structured output."
TRIAGE_TOOL = {
    "name": "submit_triage",
    "description": "Submit the triage decision for a single security alert.",
    "input_schema": {
        "type": "object",
        "properties": {
            "severity": {
                "type": "string",
                "enum": ["critical", "high", "medium", "low", "benign"],
            },
            "reasoning": {
                "type": "string",
                "description": "1-2 sentences explaining why, referencing "
                                "specific fields in the alert.",
            },
            "recommended_action": {
                "type": "string",
                "description": "One concrete next step, e.g. 'isolate host', "
                                "'disable account', 'monitor only', "
                                "'escalate to on-call analyst'.",
            },
            "false_positive_likelihood": {
                "type": "string",
                "enum": ["low", "medium", "high"],
            },
        },
        "required": ["severity", "reasoning", "recommended_action", "false_positive_likelihood"],
    },
}


def mock_triage_alert(alert: dict) -> dict:
    """
    Offline, $0 stand-in for the real Claude call. Uses simple keyword
    rules over the same fields a real triage prompt would reason about,
    and returns the identical JSON shape. This is NOT the real agent —
    it exists so the pipeline can be built, run, and demoed without an
    API key. Swap to triage_alert() (real Claude call) once billing is set up.
    """
    msg = alert.get("raw_message", "").lower()
    event_type = alert.get("event_type", "")

    if "nc.exe" in msg or "reverse" in msg or event_type == "process_spawn":
        return {
            "alert_id": alert.get("id", "unknown"),
            "severity": "critical",
            "reasoning": "[MOCK] Suspicious process spawning an external "
                         "network connection strongly resembles a reverse shell.",
            "recommended_action": "isolate host",
            "false_positive_likelihood": "low",
        }
    if "/etc/shadow" in msg or "shadow" in msg:
        return {
            "alert_id": alert.get("id", "unknown"),
            "severity": "high",
            "reasoning": "[MOCK] Access to a sensitive credential file "
                         "warrants review of the accessing user's intent.",
            "recommended_action": "escalate to on-call analyst",
            "false_positive_likelihood": "medium",
        }
    if event_type == "auth_failure" and "attempts" in msg:
        return {
            "alert_id": alert.get("id", "unknown"),
            "severity": "high",
            "reasoning": "[MOCK] Multiple rapid failed logins to a "
                         "privileged account suggests brute-force activity.",
            "recommended_action": "block source IP, disable account if repeated",
            "false_positive_likelihood": "low",
        }
    return {
        "alert_id": alert.get("id", "unknown"),
        "severity": "benign",
        "reasoning": "[MOCK] Matches expected pattern of normal internal "
                     "activity; no known-suspicious indicators.",
        "recommended_action": "monitor only",
        "false_positive_likelihood": "high",
    }


def triage_alert(alert: dict) -> dict:
    """
    Send one alert to Claude and return its structured triage decision,
    using real tool-calling: Claude must call submit_triage with its
    decision as structured arguments, rather than writing JSON as text.
    """
    response = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=400,
        system=TRIAGE_SYSTEM_PROMPT,
        tools=[TRIAGE_TOOL],
        tool_choice={"type": "tool", "name": "submit_triage"},  # force the call
        messages=[
            {
                "role": "user",
                "content": f"Triage this alert:\n{json.dumps(alert, indent=2)}",
            }
        ],
    )

    for block in response.content:
        if block.type == "tool_use" and block.name == "submit_triage":
            decision = dict(block.input)
            decision["alert_id"] = alert.get("id", "unknown")
            return decision

    # Claude didn't call the tool (shouldn't happen with tool_choice forced,
    # but handle it rather than crash the batch)
    return {
        "alert_id": alert.get("id", "unknown"),
        "severity": "unknown",
        "reasoning": "Agent did not call submit_triage as expected.",
        "recommended_action": "manual review",
        "false_positive_likelihood": "unknown",
    }


def triage_batch(alerts_path: str) -> list:
    with open(alerts_path, "r") as f:
        alerts = json.load(f)

    triage_fn = mock_triage_alert if MOCK_MODE else triage_alert

    results = []
    for alert in alerts:
        print(f"Triaging {alert['id']}...", file=sys.stderr)
        decision = triage_fn(alert)
        results.append({"alert": alert, "triage": decision})
    return results


if __name__ == "__main__":
    if MOCK_MODE:
        print(
            "No ANTHROPIC_API_KEY found — running in MOCK MODE (free, offline, "
            "no API calls). Set ANTHROPIC_API_KEY to use the real Claude agent.\n",
            file=sys.stderr,
        )

    alerts_file = sys.argv[1] if len(sys.argv) > 1 else "sample_alerts.json"
    results = triage_batch(alerts_file)

    print(json.dumps(results, indent=2))

    # Quick human-readable summary, useful for a demo/screenshot
    print("\n--- TRIAGE SUMMARY ---", file=sys.stderr)
    for r in results:
        t = r["triage"]
        print(
            f"[{t.get('severity', '?').upper()}] {r['alert']['id']}: "
            f"{t.get('recommended_action', '?')}",
            file=sys.stderr,
        )
