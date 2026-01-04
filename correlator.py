def correlate_detections(detections):
    incidents = {}
    incident_counter = 1

    for d in detections:
        key = (d["ip"], d.get("username"))

        if key not in incidents:
            incidents[key] = {
                "incident_id": None,
                "ip": d["ip"],
                "username": d.get("username"),
                "detections": [],
                "first_seen": d["metadata"]["first_seen"],
                "last_seen": d["metadata"]["last_seen"]
            }
        
        incidents[key]["detections"].append(d)

        incidents[key]["first_seen"] = min(
            incidents[key]["first_seen"],
            d["metadata"]["first_seen"]
        )
        incidents[key]["last_seen"] = max(
            incidents[key]["last_seen"],
            d["metadata"]["last_seen"]
        )

    for incident in incidents.values():
        incident["incident_id"] = f"INC-{incident_counter:04d}"
        incident_counter += 1

    return list(incidents.values())