# Log-Based IDS — LLM Triage Agent

An agent layer for the Log-Based IDS project. Instead of manually
reviewing every alert the detection engine flags, this script sends
each alert to Claude, which reasons about severity, false-positive
likelihood, and the recommended action — returning a structured JSON
decision that a dashboard or ticketing system can consume directly.

## How it works

`triage_agent.py` reads a batch of alerts (`sample_alerts.json`) and,
for each one, produces a decision in this shape:

```json
{
  "alert_id": "alert-003",
  "severity": "critical",
  "reasoning": "...",
  "recommended_action": "isolate host",
  "false_positive_likelihood": "low"
}
```

## Run it

**Offline mock mode (default, no API key required):**

```bash
pip install anthropic
python triage_agent.py sample_alerts.json
```

Runs a small rule-based stand-in instead of a live Claude call, so
the full pipeline (parsing, triage, structured output, summary) can
be exercised without an API key. Mock decisions are labeled `[MOCK]`
in the output.

**Live mode, using the Claude API:**

```bash
export ANTHROPIC_API_KEY=your_key_here
python triage_agent.py sample_alerts.json
```

The script auto-detects whether `ANTHROPIC_API_KEY` is set — no code
changes needed to switch between modes.

## Adapting it to real data

`sample_alerts.json` contains 4 example alerts. To use real output
from a log parser or detection engine, match the same field shape
(`id`, `timestamp`, `source_ip`, `event_type`, `raw_message`), or
edit the prompt in `triage_agent.py` to match a different schema.

## Roadmap

- Build a small labeled eval set to measure triage accuracy against
  known-good answers.
- Wire the agent directly to the detection engine's live output.
- Extend beyond triage: auto-draft tickets, auto-summarize risk.