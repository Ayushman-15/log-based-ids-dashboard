import sys
import os

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware

from parser.log_parser import parse_line
from detector.brute_force_detector import detect_brute_force

app = FastAPI()

# Allows our frontend HTML page to call this API without being blocked by the browser
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def load_events():
    log_file_path = os.path.join(os.path.dirname(__file__), '..', 'data', 'sample_auth.log')
    with open(log_file_path, 'r') as f:
        lines = f.readlines()

    events = []
    for line in lines:
        result = parse_line(line)
        if result:
            events.append(result)
    return events


@app.get("/api/alerts")
def get_alerts():
    events = load_events()
    flagged = detect_brute_force(events, threshold=5, window_seconds=60)

    # Convert datetime objects to strings so they can be sent as JSON
    for alert in flagged:
        alert["first_attempt"] = str(alert["first_attempt"])
        alert["last_attempt"] = str(alert["last_attempt"])

    return {"alerts": flagged}

from detector.ml_anomaly_detector import detect_anomalies_ml


@app.get("/api/ml-anomalies")
def get_ml_anomalies():
    events = load_events()
    anomalies = detect_anomalies_ml(events)
    return {"anomalies": anomalies}


@app.get("/api/events")
def get_events():
    events = load_events()
    for e in events:
        e["timestamp"] = str(e["timestamp"])
    return {"events": events, "total": len(events)}


# Serves the frontend HTML page
app.mount("/", StaticFiles(directory=os.path.join(os.path.dirname(__file__), "static"), html=True), name="static")