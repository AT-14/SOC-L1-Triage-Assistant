"""
Aggregates VirusTotal and AbuseIPDB risk scores for IP addresses using
a highest-threat-level-wins triage decision matrix.

Args:
    vt_results: dict mapping IP -> [malicious, suspicious, harmless, risk_label]
    adb_results: dict mapping IP -> [confidence_score, country, isp, risk_label]

Returns:
    dict -- vt_results with an appended final_decision per IP
"""

def ip_final_decision (vt_results,adb_results) : 
    
    for ip in vt_results.keys():
        vt_risk = vt_results[ip][3]
        abuse_risk= adb_results[ip][3]
         # Highest-threat-level-wins: escalate to the maximum risk tier across all sources
         
        if vt_risk == "HIGH" or abuse_risk == "HIGH":
            final_decision = "HIGH"

        elif vt_risk == "MEDIUM" or abuse_risk == "MEDIUM":
        
            final_decision = "MEDIUM"

        elif vt_risk == "UNKNOWN" and abuse_risk == "UNKNOWN":
        
            final_decision = "UNKNOWN"

        else:
        
            final_decision = "LOW" 
        vt_results[ip].append(final_decision)
    return vt_results