"""
AbuseIPDB v2 API client for IP address reputation lookups.
Retrieves abuse confidence scores, geolocation, and ISP metadata,
mapping results to risk tiers for SOC triage decisioning.
"""

import os 
import requests
from dotenv import load_dotenv
import ipaddress

load_dotenv()
AbuseIPDB_API_Key= os.environ.get("AIPDB_API_Key")

headers = {
    "Accept": "application/json",
    "Key": AbuseIPDB_API_Key  # AbuseIPDB requires 'Key' header field for the API token
}

def is_private_ip(ip_address):
    """Returns True if the string is a valid private/loopback/link-local IP address."""
    try:
        ip = ipaddress.ip_address(ip_address)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False  # Not a valid IP address syntax
    
def enrich_ips(ips) :
    """Enrich a list of IP addresses via AbuseIPDB and return [confidence_score, country, ISP, risk].

    Skips private/loopback/link-local IPs, returning a LOW baseline without an API call.
    """
    ips_report_dict={}
    for ip_address in ips:
        if not ip_address : 
            continue
        if is_private_ip(ip_address):
            # Private IPs are internal infrastructure; skip API call and mark LOW
            ips_report_dict[ip_address] = [0, "Internal", "Private Range", "LOW"]
            continue
        querystring = {
                        'ipAddress': ip_address,
                        'maxAgeInDays': '30'
                        }
        target_url = 'https://api.abuseipdb.com/api/v2/check'

        response = requests.get(target_url,headers=headers,params=querystring)

        if response.status_code == 200:
            
            data = response.json().get("data", {})
            is_public = data.get("isPublic", True)
            confidence_score = data.get("abuseConfidenceScore", 0)
            country = data.get("countryCode") or "Unknown"
            isp = data.get("isp") or "Unknown"

            # Non-public IP per AbuseIPDB metadata; classify as internal infrastructure
            if not is_public:
                risk = "LOW"
                country = "Internal"
                isp = "Private Range"
            else:
                # Assign risk tier based on AbuseIPDB abuse confidence score thresholds
                if confidence_score >= 50:
                    risk = "HIGH"
                elif confidence_score >= 15:
                    risk = "MEDIUM"
                else:
                    risk = "LOW"

            ips_report_dict[ip_address] = [confidence_score, country, isp, risk]
        # 401: Invalid or missing API key
        elif response.status_code == 401:
            print(f"[-] AbuseIPDB Auth Failure: 401 Unauthorized. Verify your API key.")
            ips_report_dict[ip_address] = [0, "ERROR", "ERROR", "AUTH_ERROR"]
        
        # 429: Daily rate limit reached (free tier: 1,000 requests per day)
        elif response.status_code == 429:
            print(f"[-] AbuseIPDB Rate Limit Exceeded: 429. Free tier checks exhausted.")
            ips_report_dict[ip_address] = [0, "ERROR", "ERROR", "RATE_LIMIT_ERROR"]
        
        # Unexpected HTTP error: server issue, network disruption, or unknown failure
        else:
            print(f"[-] AbuseIPDB API Failure for {ip_address}: HTTP {response.status_code}")
            ips_report_dict[ip_address] = [0, "ERROR", "ERROR", f"ERROR ({response.status_code})"]
    
    return ips_report_dict