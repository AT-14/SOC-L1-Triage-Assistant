"""
VirusTotal v3 API client for enriching IPs, domains, file hashes, and URLs.
Parses last_analysis_stats from VT responses and maps detection counts to
risk tiers (HIGH / MEDIUM / LOW / UNKNOWN) for SOC triage consumption.
"""

import os
import requests
from dotenv import load_dotenv
import base64
import ipaddress

load_dotenv() # Load environment variables from .env for API key retrieval
VT_API_Key = os.environ.get("VT_API_Key")
if not VT_API_Key:
    print("Missing VirusTotal API key.")
    exit()
headers = {
            "accept": "application/json",
            "x-apikey": VT_API_Key
        }


def is_private_ip(ip_address):
    """Returns True if the string is a valid private/loopback/link-local IP address."""
    try:
        ip = ipaddress.ip_address(ip_address)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False  # Not a valid IP address syntax

def enrich_ips (ips) :
    """Enrich a list of IP addresses via VT and return a dict of [malicious, suspicious, harmless, risk].

    Skips private/loopback/link-local IPs, returning a LOW baseline without an API call.
    """
    ips_report_dict={}
    for ip_address in ips:
        if not ip_address : 
            continue
    
        if is_private_ip(ip_address):
            ips_report_dict[ip_address] = [0, 0, 0, "LOW"]
            continue
    
        # Query VT IP address endpoint and parse the last_analysis_stats from the response
        target_url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
        response = requests.get(target_url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            # Extract per-category detection counts from the VT analysis response
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)                     
            harmless = stats.get("harmless", 0)
            suspicious = stats.get("suspicious", 0)
            if malicious >= 5 or suspicious >= 5:
                risk = "HIGH"              
            elif malicious >= 1 or suspicious >= 1:
                risk = "MEDIUM"
            else:
                risk = "LOW"
            ips_report_dict[ip_address] = [malicious , suspicious , harmless , risk]
        
        elif response.status_code == 404:
            # 404 indicates the indicator is not indexed in VT; mark as UNKNOWN
            ips_report_dict[ip_address] = [0, 0, 0, "UNKNOWN"]

        else:
            # Non-404 failure: authentication, rate limiting, or connectivity error
            print(f"[-] API Failure for {ip_address}: HTTP {response.status_code}")
            ips_report_dict[ip_address] = [0, 0, 0, f"ERROR ({response.status_code})"]
    
    return ips_report_dict

def enrich_domains (domains) :
    """Enrich a list of domains via VT and return a dict of [malicious, suspicious, harmless, risk]."""
    domains_report_dict={}
    for domain in domains:
        if not domain : 
            continue
        # Query VT domain endpoint and parse the last_analysis_stats from the response
        target_url = f"https://www.virustotal.com/api/v3/domains/{domain}"
        response = requests.get(target_url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            # Extract per-category detection counts from the VT analysis response
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)                     
            harmless = stats.get("harmless", 0)
            suspicious = stats.get("suspicious", 0)
            if malicious >= 5 or suspicious >= 5:
                risk = "HIGH"              
            elif malicious >= 1 or suspicious >= 1:
                risk = "MEDIUM"
            else:
                risk = "LOW"
            domains_report_dict[domain] = [malicious , suspicious , harmless , risk]

        elif response.status_code == 404:
            # 404 indicates the indicator is not indexed in VT; mark as UNKNOWN
            domains_report_dict[domain] = [0, 0, 0, "UNKNOWN"]

        else:
            # Non-404 failure: authentication, rate limiting, or connectivity error
            print(f"[-] API Failure for {domain}: HTTP {response.status_code}")
            domains_report_dict[domain] = [0, 0, 0, f"ERROR ({response.status_code})"]
    return domains_report_dict
    
def enrich_hashes (hashes) :
    """Enrich a list of file hashes via VT and return a dict of [malicious, suspicious, harmless, risk]."""
    hashes_report_dict={}
    for hash in hashes:
        if not hash : 
            continue
        # Query VT file hash endpoint and parse the last_analysis_stats from the response
        target_url = f"https://www.virustotal.com/api/v3/files/{hash}"
        response = requests.get(target_url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            # Extract per-category detection counts from the VT analysis response
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)                     
            harmless = stats.get("harmless", 0)
            suspicious = stats.get("suspicious", 0)
            if malicious >= 5 or suspicious >= 5:
                risk = "HIGH"              
            elif malicious >= 1 or suspicious >= 1:
                risk = "MEDIUM"
            else:
                risk = "LOW"
            hashes_report_dict[hash] = [malicious , suspicious , harmless , risk]
        
        elif response.status_code == 404:
            # 404 indicates the indicator is not indexed in VT; mark as UNKNOWN
            hashes_report_dict[hash] = [0, 0, 0, "UNKNOWN"]

        else:
            # Non-404 failure: authentication, rate limiting, or connectivity error
            print(f"[-] API Failure for {hash}: HTTP {response.status_code}")
            hashes_report_dict[hash] = [0, 0, 0, f"ERROR ({response.status_code})"]
    
    return  hashes_report_dict

def enrich_urls (urls) :
    """Enrich a list of URLs (including defanged variants) via VT and return [malicious, suspicious, harmless, risk]."""
    urls_report_dict={}
    for url in urls:
        if not url : 
            continue
        # Defang reversal: restore raw URL, then base64-encode for VT URL identifier lookup
        clean_url = url.replace("[.]", ".").replace("hxxp", "http")
        encoded_url = base64.urlsafe_b64encode(clean_url.encode()).decode().strip("=")
        target_url = f"https://www.virustotal.com/api/v3/urls/{encoded_url}"
        response = requests.get(target_url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            # Extract per-category detection counts from the VT analysis response
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)                     
            harmless = stats.get("harmless", 0)
            suspicious = stats.get("suspicious", 0)
            if malicious >= 5 or suspicious >= 5:
                risk = "HIGH"              
            elif malicious >= 1 or suspicious >= 1:
                risk = "MEDIUM"
            else:
                risk = "LOW"
            urls_report_dict[url] = [malicious , suspicious , harmless , risk]
        
        elif response.status_code == 404:
            # 404 indicates the indicator is not indexed in VT; mark as UNKNOWN
            urls_report_dict[url] = [0, 0, 0, "UNKNOWN"]

        else:
            # Non-404 failure: authentication, rate limiting, or connectivity error
            print(f"[-] API Failure for {url}: HTTP {response.status_code}")
            urls_report_dict[url] = [0, 0, 0, f"ERROR ({response.status_code})"]
    
    return  urls_report_dict