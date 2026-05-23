# Automated Threat Intelligence IOC Triage Pipeline

An automated Python-based engineering pipeline designed to parse unstructured data artifacts, extract unique Indicators of Compromise (IOCs), aggregate multi-source reputation metrics, and output a unified, triage-ready threat assessment report.

## 🛠️ Project Core Capabilities
* **Automated Log Parsing:** Extracts multi-type indicators (IPs, Domains, URLs, File Hashes, and Emails) out of messy technical input.
* **Multi-Source Reputation Enrichment:** Interfaces simultaneously with the **VirusTotal** and **AbuseIPDB** API frameworks.
* **Internal Performance Optimizations:** Employs defensive validation logic to automatically bypass lookup API limits for internal corporate infrastructure (RFC 1918 private ranges) and correlates email domains to conserve API quota metrics.
* **Analytical Risk Matrix Execution:** Employs a custom "Highest Wins" triage algorithm in a dedicated evaluation engine to distill complex threat vectors down to a singular, prioritized classification level (`HIGH`, `MEDIUM`, `LOW`, or `UNKNOWN`).

## 📁 Repository Architecture
```text
├── analyzers/
│   ├── __init__.py
│   └── risk_analyzer.py       # Triage decision matrix calculation matrix
├── enrichers/
│   ├── __init__.py
│   ├── abuseipdb.py          # Connects to AbuseIPDB API engine
│   └── virustotal.py         # Connects to VirusTotal API engine
├── extractors/
│   ├── __init__.py
│   └── ioc_extractor.py       # Extracts IPs, hashes, and domains from logs
├── output/
│   └── csv_report.csv        # Generated triage results
├── reports/
│   ├── __init__.py
│   └── csv_report.py         # Compiles standardized scannable spreadsheets
├── samples/
│   └── sample_log.txt        # Test log file containing sample IOCs
├── .env.example              # Blueprint configuration file for credentials
├── .gitignore                # Shields caches, logs, and private keys from Git
├── main.py                   # Pipeline orchestration hub
├── README.md                 # Project documentation
└── requirements.txt          # Python dependencies (requests, etc.)
