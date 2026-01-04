import argparse
from parser.ssh_parser import parse_ssh_line
from storage.db import initialize_db, insert_auth_event
from detections.run_detections import run_detections
from risk_engine import calculate_risk, risk_to_severity, load_risk_config
from alert_engine import create_alert
from correlator import correlate_detections
from storage.metadata_writer import write_incident_metadata
from config.config_loader import load_config

# Add CLI flag
def parse_args():
    parser = argparse.ArgumentParser(description="SSH log analyzer")
    parser.add_argument(
        "--config",
        type=str,
        default="config/config.json",
        help="Path to the JSON config file"
    )
    return parser.parse_args()

# Load configs
args = parse_args()
config = load_config(args.config)
load_risk_config(config)

# Define paths and values from config
LOG_FILE = config["paths"]["log_file"]
METADATA_OUTPUT = config["paths"]["metadata_output"]
severity_order = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
MIN_ALERT_SEVERITY = config["alerts"]["min_severity"]

def main():
    initialize_db()

    # Parse the SSH logs if possible
    with open(LOG_FILE, "r") as f:
        for line in f:
            event = parse_ssh_line(line)
            if event:
                insert_auth_event(event)
            else:
                print("UNPARSED:", line.strip())

    # What happened, correlate
    detections = run_detections()
    incidents = correlate_detections(detections)

    metadata_incidents = []

    # Iterate through correlated incidents, calculate risk & severity, store alerts and JSON metadata
    for incident in incidents:
        risk = calculate_risk(incident["detections"])
        severity = risk_to_severity(risk)
        
        if severity_order.index(severity) >= severity_order.index(MIN_ALERT_SEVERITY):
            create_alert(
                ip=incident["ip"],
                username=incident["username"],
                risk_score=risk,
                severity=severity,
                detections=incident["detections"]
            )

            window_minutes = max(
                d["metadata"]["window_minutes"]
                for d in incident["detections"]
                if "window_minutes" in d["metadata"]
            )

            metadata_incidents.append({
                "incident_id": incident["incident_id"],
                "ip": incident["ip"],
                "username": incident["username"],
                "severity": severity,
                "risk_score": risk,
                "first_seen": incident["first_seen"],
                "last_seen": incident["last_seen"],
                "window_minutes": window_minutes,
                "detections": list(
                    {d["type"] for d in incident["detections"]}
                )
            })

    write_incident_metadata(metadata_incidents, METADATA_OUTPUT)

if __name__ == "__main__":
    main()