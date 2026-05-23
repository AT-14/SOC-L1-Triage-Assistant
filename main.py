"""
Entry point for the SOC L1 Triage Assistant pipeline.
Orchestrates IOC extraction, threat intelligence enrichment, risk-scoring
analysis, and CSV report generation from raw security log files.
"""

from extractors import ioc_extractor
from enrichers import virustotal,abuseipdb
from analyzers import risk_analyzer
from reports import csv_report


def main() :
    """Execute the full SOC triage pipeline: extract, enrich, analyze, and report."""
    logs_file_path = r"samples\sample_log.txt"

    with open(logs_file_path, "r", encoding="utf-8") as log_file:
        logs = log_file.read()

    all_iocs = ioc_extractor.extract_all_iocs(logs)

    ips = all_iocs['IPs']
    vt_ips_enrichement1 = virustotal.enrich_ips(ips)
    adb_ips_enrichement = abuseipdb.enrich_ips(ips)
    final_vt_decision = risk_analyzer.ip_final_decision(vt_ips_enrichement1,adb_ips_enrichement)

    domains = all_iocs['Domains']
    emails = all_iocs['Emails']
    for email in emails:
        if email and "@" in email:
            domain_part = email.split("@")[-1]
            domains.append(domain_part)  # Extract domain from email address for VT domain enrichment

    domains_enrichement = virustotal.enrich_domains(domains)

    emails_enrichement = {}
    for email in emails:
        if email and "@" in email:
            domain_part = email.split("@")[-1]

            # Retrieve VT analysis for the extracted domain; default to clean verdict if not found
            score_data = domains_enrichement.get(domain_part, [0, 0, 0, "LOW"])

            # Map domain-level enrichment result back to the original email address key
            emails_enrichement[email] = score_data

    hashes = all_iocs['Hashes']
    hashes_enrichement = virustotal.enrich_hashes(hashes)

    urls = all_iocs['URLs']
    urls_enrichement = virustotal.enrich_urls(urls)


    report_write = csv_report.write_report(final_vt_decision , adb_ips_enrichement , emails_enrichement 
                                           , domains_enrichement , hashes_enrichement , urls_enrichement)

if __name__ == "__main__" : 
    main()
    print("Success: Triage results successfully compiled and saved to 'output/csv_report.csv'.")
