# SSH Intrusion Detection Dashboard

A log-based intrusion detection system that parses SSH authentication logs, detects brute-force login attempts using a sliding-window algorithm, and displays real-time alerts on a live dashboard.

![Dashboard Screenshot](docs/dashboard-screenshot.png)

## Overview

This project simulates a core SOC (Security Operations Center) workflow: ingesting raw auth logs, extracting structured events, applying detection logic to flag malicious patterns, and surfacing those alerts in a way an analyst could actually act on.

## Features

- **Regex-based log parser** — extracts timestamp, event type, username, and source IP from raw SSH auth log lines, handling both successful and failed login formats (including the "invalid user" variant)
- **Sliding-window brute-force detection** — flags any source IP with 5+ failed login attempts within a 60-second window, tuned to catch both fast automated attacks and slower, more evasive ones while avoiding false positives on legitimate mistyped passwords
- **Live dashboard** — FastAPI backend serving JSON, rendered on a lightweight HTML/JS frontend showing total events parsed and detailed brute-force alerts (source IP, attempt count, time window, usernames tried)

## Architecture

sample_auth.log → log_parser.py → structured events → brute_force_detector.py → alerts → FastAPI → dashboard


- `data/` — sample log generator (simulates realistic SSH auth log data for testing)
- `parser/log_parser.py` — regex-based log line parser
- `detector/brute_force_detector.py` — sliding-window brute-force detection engine
- `dashboard/api.py` — FastAPI backend, serves parsed events and alerts as JSON
- `dashboard/static/index.html` — dashboard frontend
- `tests/test_parser.py` — end-to-end test script (parse → detect → print results)

  ## LLM-Agent Triage Layer

  `/log-ids-agent` contains an experimental extension that uses the
  Claude API to auto-triage security alerts — classifying severity,
  false-positive likelihood, and recommending remediation actions as
  structured JSON. See [log-ids-agent/README.md](./log-ids-agent/README.md)
  for details and usage.

## Why a 60-second window with a threshold of 5?

Real brute-force attempts vary in pace — some automated tools fire rapidly, others space out attempts to evade simple rate-limiting. A narrow window (e.g. 10 seconds) misses slower attacks; too wide a window risks false positives on legitimate users who mistype their password once. Testing against simulated attack timing (12 attempts spread across ~65 seconds) showed 60 seconds / 5 attempts as a reasonable balance — this is tunable via function parameters.

## Tech Stack

- Python 3
- FastAPI + Uvicorn
- Regex, datetime, collections (stdlib)
- HTML/CSS/JavaScript (vanilla, no frontend framework)

## Running Locally

```bash
# Clone the repo
git clone https://github.com/Ayushman-15/log-based-ids-dashboard.git
cd log-based-ids-dashboard

# Set up virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install fastapi uvicorn

# Generate sample log data
cd data
python3 generate_sample_logs.py
cd ..

# Run the server
uvicorn dashboard.api:app --reload

# Visit http://localhost:8001 in your browser
```

## Roadmap

- [ ] Statistical anomaly detection (isolation forest) as a secondary detection layer
- [ ] Additional detection rules (e.g. impossible-travel / geographically implausible logins)
- [ ] Support for ingesting real, live log files instead of static samples