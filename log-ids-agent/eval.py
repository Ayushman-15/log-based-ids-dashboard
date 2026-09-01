"""
Eval Harness for the Log-Based IDS Triage Agent
-------------------------------------------------
Answers the question the JD raises directly: "how do you know the
agent triaged correctly?"

This script runs the triage agent (triage_agent.py) against a small
set of hand-labeled alerts (eval_alerts.json) where the correct
severity and action are already known, and reports pass/fail per
alert plus an overall accuracy score.

This is deliberately small (3 cases) and deliberately not the full
production answer — it's a real, working example of the *pattern*:
ground truth in, agent output out, automated comparison, pass/fail
score. Growing this to dozens of hand-labeled cases covering more
edge cases is the natural next step.

Usage:
    # Against the real Claude agent (needs an ANTHROPIC_API_KEY with credits):
    export ANTHROPIC_API_KEY=your_key_here
    python eval.py

    # Against the free offline mock agent (no key needed):
    python eval.py
"""

import json
import sys

from triage_agent import MOCK_MODE, mock_triage_alert, triage_alert


def run_eval(eval_path: str = "eval_alerts.json") -> None:
    with open(eval_path, "r") as f:
        cases = json.load(f)

    triage_fn = mock_triage_alert if MOCK_MODE else triage_alert
    mode_label = "MOCK (offline, free)" if MOCK_MODE else "LIVE (Claude API)"

    print(f"Running eval against {mode_label} agent — {len(cases)} cases\n")

    passed = 0
    for case in cases:
        alert = case["alert"]
        expected_severity = case["expected_severity"]
        expected_action_fragment = case["expected_action_contains"]

        result = triage_fn(alert)

        severity_ok = result.get("severity") == expected_severity
        action_ok = expected_action_fragment.lower() in result.get(
            "recommended_action", ""
        ).lower()
        case_passed = severity_ok and action_ok

        status = "PASS" if case_passed else "FAIL"
        print(f"[{status}] {alert['id']}")
        print(f"        expected: severity={expected_severity}, "
              f"action contains '{expected_action_fragment}'")
        print(f"        got:      severity={result.get('severity')}, "
              f"action='{result.get('recommended_action')}'")
        if not case_passed:
            print(f"        why this matters: {case['why']}")
        print()

        if case_passed:
            passed += 1

    total = len(cases)
    print(f"--- RESULT: {passed}/{total} passed ({100 * passed // total}%) ---")


if __name__ == "__main__":
    if MOCK_MODE:
        print(
            "No ANTHROPIC_API_KEY set — evaluating the free MOCK agent, "
            "not the real Claude agent. Set ANTHROPIC_API_KEY to eval the "
            "real thing.\n",
            file=sys.stderr,
        )
    run_eval()
