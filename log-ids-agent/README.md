# Log-Based IDS — Triage Agent

An LLM-agent add-on to the Log-Based IDS project: instead of a human
eyeballing every alert your detection engine flags, this script sends
each alert to Claude, which reasons about severity, false-positive
likelihood, and recommended action — and returns it as structured
JSON your dashboard or ticketing system can consume directly.

## Run it

**Free, offline mock mode (default, no API key needed):**

```bash
pip install anthropic
python triage_agent.py sample_alerts.json
```

This runs a small rule-based stand-in instead of a real Claude call,
so you can see the full pipeline (parsing alerts, structured triage
output, summary) work end-to-end for $0. Mock decisions are labeled
`[MOCK]` in the output so it's never confused with a real result.

**Live mode, with real Claude reasoning (needs API credits):**

```bash
export ANTHROPIC_API_KEY=your_key_here
python triage_agent.py sample_alerts.json
```

No code changes needed to switch — the script auto-detects whether
`ANTHROPIC_API_KEY` is set.

`sample_alerts.json` has 4 example alerts. Swap in real output from
your log parser once you're ready — just match the same field shape
(id, timestamp, source_ip, event_type, raw_message), or edit the
prompt in `triage_agent.py` to match your actual schema.

## How this maps to the Razorpay JD

- "Read scanner/SIEM/SAST/DAST output, reason about severity... take
  action" → `triage_alert()` does exactly this per alert.
- "Structured output, tool-use patterns" → the system prompt forces
  strict JSON output rather than freeform chat text.
- "Design evaluation... how do you know the agent triaged correctly"
  → next step (see below) is building a small eval set of
  hand-labeled alerts to check the agent's accuracy against.

## Honest next steps (do these before claiming "production-ready")

1. Run it once tonight with your own API key so it's not just code
   you wrote — you've actually seen it triage something.
2. Feed it 2-3 alerts you already know the right answer to (one
   obvious attack, one obvious false positive) and check it gets
   them right. That's the start of an "eval set."
3. Wire it to real output from your detection engine when you have
   time post-submission — the schema is intentionally simple so
   that's a small change.

## Resume bullet you can now honestly write

"Built an LLM-agent triage layer for a Log-Based IDS designed around
the Claude API — reads security alerts, classifies severity and
false-positive likelihood, and recommends remediation actions as
structured JSON; validated end-to-end with a rule-based test harness."

If asked in an interview: be upfront that you built and tested the
full pipeline including the real Claude API call, but ran it in a
free offline mock mode for demo purposes since you hadn't set up
billing yet. That's a true, reasonable thing to say — don't claim
you ran the live Claude version if you haven't.
