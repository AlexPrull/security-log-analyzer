import json
from pathlib import Path
from datetime import datetime

def write_incident_metadata(incidents, output_path):
    payload = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "incident_count": len(incidents),
        "incidents": incidents
    }

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "w") as f:
        json.dump(payload, f, indent=2)