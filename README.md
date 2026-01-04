# SECURITY LOG ANALYZER


## Description
A Python tool that analyzes SSH logs and detects possible threats, including brute force attempts, password spraying, login after failures. Generates alerts and stores incident metadata in JSON.


## Features
- Parse SSH auth logs
- Detect:
  - IP brute force
  - User brute force
  - Password spraying
  - Login after failed attempts
- Correlate detections based on IP, username
- Risk scoring and severity classification:
  - Low, Medium, High, Critical
- Generate JSON metadata
- Configurable via config.json
- Optional CLI flag to override config file


## Instructions
```bash
#Run with default config:
python main.py

#Change config file using CLI flag:
python main.py --config pathTo/yourConfig.json
```
Config includes the following, all able to be modified:
- `paths.log_file` → Path to your SSH log file
- `paths.metadata_output` → Where incident JSON is saved
- `alerts.min_severity` → Minimum severity to trigger an alert (**Currently MEDIUM**)
- `risk.base_risk` → Risk weights for each detection type


## How The Program Works
When you run the analyzer, it follows this sequence:

1. **Load Configuration**
   - Reads JSON file (default: `config/config.json`)
   - Defines paths and values included in the config file (listed in _Instructions_)

2. **Initialize Database**
   - Prepares SQLite database (auth_events.db) to store parsed SSH events

3. **Parse SSH Logs**
   - Reads log file
   - Regex converts the raw logs to structured events
   - Structured data inserted into database (auth_events table)

4. **Run Detections**
   - Detections query the database to identify suspicious patterns (listed in _Features_)

5. **Correlate Detections**
   - Groups detections by IP and/or username into **incidents**
   - Aggregates metadata (first_seen, last_seen, window_minutes)

6. **Calculate Risk and Severity**
   - Main program iterates through correlated incidents to calculate risk and severity
   - Base risk per detection is pulled from config, then incremented based on metadata (typically number of failed attempts)
   - Assigns severity level: LOW, MEDIUM, HIGH, CRITICAL

7. **Create Alerts**
   - Generates alerts for incidents exceeding the configured severity threshold, stored in alerts table

8. **Store JSON Metadata**
   - Writes incidents in a structured JSON file
   - Summary includes incident ID, IP, username, severity, risk score, first & last seen times, window minutes, and detections

**Full Pipeline:**
SSH Logs --> Parsing --> DB --> Detections --> Correlation --> Risk & Severity --> Alerts & JSON


## JSON Output Example
```json
{
  "generated_at": "2026-01-01T18:11:55.548168Z",
  "incident_count": 2,
  "incidents": [
    {
      "incident_id": "INC-0001",
      "ip": "203.0.113.50",
      "username": null,
      "severity": "CRITICAL",
      "risk_score": 18,
      "first_seen": "2026-01-12 02:01:01",
      "last_seen": "2026-01-12 02:01:23",
      "window_minutes": 10,
      "detections": [
        "ip_brute_force",
        "password_spray"
      ]
    },
    {
      "incident_id": "INC-0002",
      "ip": null,
      "username": "root",
      "severity": "MEDIUM",
      "risk_score": 6,
      "first_seen": "2026-01-12 02:01:01",
      "last_seen": "2026-01-12 02:01:23",
      "window_minutes": 2,
      "detections": [
        "ip_brute_force"
      ]
    }
  ]
}
```