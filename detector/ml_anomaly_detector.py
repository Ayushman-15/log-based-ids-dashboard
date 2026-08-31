from sklearn.ensemble import IsolationForest
from collections import defaultdict
import numpy as np


def extract_features(events):
    """
    Groups events by IP and computes behavioral features for each IP:
    - failed_count: how many failed login attempts
    - unique_usernames: how many different usernames were tried
    - avg_seconds_between_attempts: how fast the attempts came in
    """
    events_by_ip = defaultdict(list)
    for e in events:
        if e["event"] == "failed":
            events_by_ip[e["ip"]].append(e)

    ip_features = {}
    for ip, ip_events in events_by_ip.items():
        ip_events.sort(key=lambda e: e["timestamp"])

        failed_count = len(ip_events)
        unique_usernames = len(set(e["user"] for e in ip_events))

        if failed_count > 1:
            gaps = [
                (ip_events[i + 1]["timestamp"] - ip_events[i]["timestamp"]).total_seconds()
                for i in range(len(ip_events) - 1)
            ]
            avg_gap = sum(gaps) / len(gaps)
        else:
            avg_gap = 999  # a single isolated failure has no "pace" — treat as clearly non-urgent

        ip_features[ip] = {
            "failed_count": failed_count,
            "unique_usernames": unique_usernames,
            "avg_seconds_between_attempts": avg_gap,
        }

    return ip_features


def detect_anomalies_ml(events, contamination=0.2):
    """
    Uses Isolation Forest to flag IPs whose behavior looks statistically
    unusual compared to the rest of the traffic.

    'contamination' is our rough estimate of what fraction of IPs are
    likely malicious — Isolation Forest uses this to decide how strict
    to be. 0.2 means "assume up to ~20% of IPs might be anomalous."
    """
    ip_features = extract_features(events)

    if len(ip_features) < 2:
        # Isolation Forest needs at least a couple of data points to compare against
        return []

    ips = list(ip_features.keys())
    feature_matrix = np.array([
        [
            ip_features[ip]["failed_count"],
            ip_features[ip]["unique_usernames"],
            ip_features[ip]["avg_seconds_between_attempts"],
        ]
        for ip in ips
    ])

    model = IsolationForest(contamination=contamination, random_state=42)
    predictions = model.fit_predict(feature_matrix)  # -1 = anomaly, 1 = normal
    scores = model.decision_function(feature_matrix)  # lower = more anomalous

    results = []
    for i, ip in enumerate(ips):
        if predictions[i] == -1:
            results.append({
                "ip": ip,
                "anomaly_score": round(float(scores[i]), 4),
                **ip_features[ip],
            })

    # sort most anomalous first
    results.sort(key=lambda r: r["anomaly_score"])
    return results