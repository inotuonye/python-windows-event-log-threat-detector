# Windows Event Log Threat Detector

A Python-based threat detection tool that analyzes exported Windows
Event Logs for suspicious security activity. The detector identifies
common attack indicators such as brute force login attempts, suspicious
process execution, privileged account activity, and other high-risk
Windows security events.

This project demonstrates practical Security Operations Center (SOC)
concepts including log analysis, threat detection, event correlation,
and automated alert generation.

------------------------------------------------------------------------

## Features

-   Detects multiple Windows security events
-   Identifies possible brute force attacks
-   Detects suspicious process execution
-   Monitors privileged account activity
-   Detects audit log clearing
-   Detects new user account creation
-   Detects users added to security groups
-   Generates severity-based alerts
-   Creates a JSON threat report
-   Configurable brute force detection threshold

------------------------------------------------------------------------

## Threats Detected

  Event ID   Detection                            Severity
  ---------- ------------------------------------ ----------
  1102       Security Audit Log Cleared           Critical
  4625       Possible Brute Force Attack          High
  4672       Special Privileges Assigned          Medium
  4720       New User Account Created             High
  4732       User Added to Local Security Group   High
  4688       Suspicious Process Execution         High

The detector also watches for commonly abused Windows utilities
including:

-   powershell.exe
-   cmd.exe
-   certutil.exe
-   mshta.exe
-   rundll32.exe
-   regsvr32.exe

------------------------------------------------------------------------

## Technologies Used

-   Python 3
-   argparse
-   csv
-   json
-   dataclasses
-   pathlib
-   collections.Counter

------------------------------------------------------------------------

## Project Structure

``` text
Windows-Event-Log-Threat-Detector/
│
├── windows_event_threat_detector.py
├── sample_windows.csv
├── windows_threat_report.json
└── README.md
```

------------------------------------------------------------------------

## Sample Input

The detector expects an exported Windows Event Log in CSV format with
the following columns:

``` text
timestamp
event_id
username
source_ip
process_name
message
```

------------------------------------------------------------------------

## Example Usage

Run with the default brute force threshold:

``` bash
python windows_event_threat_detector.py sample_windows.csv
```

Specify a custom brute force threshold:

``` bash
python windows_event_threat_detector.py sample_windows.csv --threshold 5
```

Specify a custom output filename:

``` bash
python windows_event_threat_detector.py sample_windows.csv --output report.json
```

------------------------------------------------------------------------

## Example Output

``` text
WINDOWS EVENT LOG THREAT REPORT

[Critical] Security Audit Log Cleared

Event ID: 1102
User: administrator
Source IP: 10.0.0.5

[High] Possible Brute Force Attack

Event ID: 4625
User: administrator
Source IP: 192.168.1.55

[High] Suspicious Process Execution

Event ID: 4688
Process: powershell.exe
```

A JSON report is also generated containing all alerts and a severity
summary.

------------------------------------------------------------------------

## Skills Demonstrated

-   Windows Event Log Analysis
-   Threat Detection
-   SOC Alert Generation
-   Security Monitoring
-   Event Correlation
-   Defensive Security
-   Python Automation
-   Incident Detection
-   JSON Report Generation
-   Log Parsing

------------------------------------------------------------------------

## Possible Future Improvements

-   MITRE ATT&CK technique mapping
-   Sigma rule integration
-   YARA support
-   Email alerting
-   Real-time Windows Event Log monitoring
-   SIEM integration (Splunk, Microsoft Sentinel, Elastic)
-   HTML dashboard reporting
-   Threat scoring system
-   GeoIP enrichment
-   IOC lookup integration

------------------------------------------------------------------------

## Why I Built This

I built this project to strengthen my defensive cybersecurity and Python
development skills by creating a tool that simulates a common Security
Operations Center (SOC) workflow. Instead of simply parsing logs, the
application correlates Windows security events, prioritizes threats by
severity, and produces structured reports that could be integrated into
larger security monitoring environments.

This project demonstrates practical experience with log analysis,
automation, threat detection, and security-focused software development.

## Author

**Ike Otuonye**

Cybersecurity Student | Aspiring Security Professional

------------------------------------------------------------------------
