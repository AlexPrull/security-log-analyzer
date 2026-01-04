BASE_RISK = {}

def load_risk_config(config):
    global BASE_RISK
    BASE_RISK = config.get("risk", {}).get("base_risk", {})


def calculate_risk(detections):
    total_risk = 0
    for d in detections:
        risk = BASE_RISK.get(d["type"], 0)

        if d["type"] in ("ip_brute_force", "user_brute_force"):
            failures = d["metadata"]["failures"]

            if failures >= 20:
                risk += 5
            elif failures >= 10:
                risk += 3
            elif failures >= 5:
                risk += 1
        
        elif d["type"] == "password_spray":
            unique_users = d["metadata"]["unique_users"]
            failures = d["metadata"]["failures"]

            if failures >= 20 or unique_users >= 10:
                risk += 5
            elif failures >= 10 or unique_users >= 5:
                risk += 3
            elif failures >= 5 or unique_users >= 3:
                risk += 1

        risk = min(risk, 10)
        total_risk += risk

    return total_risk

def risk_to_severity(total_risk):
    if total_risk >= 15:
        return "CRITICAL"
    if total_risk >= 10:
        return "HIGH"
    if total_risk >= 5:
        return "MEDIUM"
    if total_risk >= 0:
        return "LOW"