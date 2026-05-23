"""
Regex-based IOC extractor for parsing raw security logs.
Identifies and returns sorted, deduplicated lists of IP addresses,
email addresses, domains, file hashes (MD5/SHA1/SHA256), and URLs.
"""

import re


def extract_ips (logs) :
    """Extract unique, deduplicated IPv4 addresses from raw log text using regex."""
    ip_regex = r"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)"
    ips = sorted(set(re.findall(ip_regex, logs)))
    return ips

def extract_emails (logs) :
    """Extract unique email addresses from raw log text using regex."""
    email_regex = r"[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}"
    emails = sorted(set(re.findall(email_regex, logs)))
    return emails

def extract_domains (logs) :
    """Extract unique domain names from raw log text, excluding common file extensions."""
    domain_regex = r"\b(?:[a-zA-Z0-9-]+\.)+(?!exe\b|dll\b|txt\b|log\b)[a-zA-Z]{2,}\b"
    domains = sorted(set(re.findall(domain_regex, logs)))
    return domains

def extract_hashes (logs) :
    """Extract unique MD5 (32), SHA1 (40), and SHA256 (64) hashes from raw log text."""
    hash_regex = r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b"
    hashes = sorted(set(re.findall(hash_regex, logs)))
    return hashes

def extract_urls (logs) :
    """Extract unique URLs (including defanged hxxp/hxxps variants) from raw log text."""
    url_regex = r"\b(?:https?|hxxps?):\/\/(?:[a-zA-Z0-9-_\.]+|\[\.\])+[\/\w \.-]*\/?"
    urls = sorted(set(re.findall(url_regex,logs)))
    return urls

def extract_all_iocs(logs) :
    """Run all IOC extractors and return a categorized dictionary of results."""
    return {
        'IPs':extract_ips(logs),
        'Emails':extract_emails(logs),
        'Domains':extract_domains(logs),  
        'Hashes':extract_hashes(logs),
        'URLs':extract_urls(logs)
            }
