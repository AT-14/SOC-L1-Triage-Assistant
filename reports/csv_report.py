"""
CSV report writer for SOC triage results.
Exports enriched IOC data with risk classifications to a structured CSV file
suitable for ingestion into SIEM dashboards or ticketing systems.
"""

import csv


def write_report(vt_ips , adb_ips , emails , domains , hashes ,urls) :
    """Write enriched IOC data and risk classifications to a CSV report.

    Each row includes the indicator value, type, VT detection counts,
    AbuseIPDB metadata, and the final triage decision.
    """
    csv_report = r'output\csv_report.csv'

    with open (csv_report , 'w', newline='') as report : 
        default_value = 'N/A'
        writer = csv.DictWriter(report , fieldnames=['Indicator', 'Type', 'VT_Malicious', 'VT_Suspicious', 
                                                  'Abuse_Score', 'Country', 'ISP', 'Final_Decision'])
        writer.writeheader()

        for ip in adb_ips : 
            writer.writerow({'Indicator':ip , 'Type':'IP' , 'VT_Malicious': vt_ips[ip][0] ,
                             'VT_Suspicious':vt_ips[ip][1] , 'Abuse_Score':adb_ips[ip][0] , 
                             'Country': adb_ips[ip][1] , 'ISP':adb_ips[ip][2] , 'Final_Decision': vt_ips[ip][4] })

        for email in emails : 
            writer.writerow({'Indicator':email , 'Type':'Email' , 'VT_Malicious': emails[email][0] ,
                             'VT_Suspicious':emails[email][1] , 'Abuse_Score':default_value , 
                             'Country': default_value , 'ISP':default_value , 'Final_Decision': emails[email][3] })
        
        for domain in domains : 
            writer.writerow({'Indicator':domain , 'Type':'Domain' , 'VT_Malicious': domains[domain][0] ,
                             'VT_Suspicious':domains[domain][1] , 'Abuse_Score':default_value , 
                             'Country': default_value , 'ISP':default_value , 'Final_Decision': domains[domain][3] })
            
        for hash in hashes : 
            writer.writerow({'Indicator':hash , 'Type':'Hash' , 'VT_Malicious': hashes[hash][0] ,
                             'VT_Suspicious':hashes[hash][1] , 'Abuse_Score':default_value , 
                             'Country': default_value , 'ISP':default_value , 'Final_Decision': hashes[hash][3] })
        
        for url in urls : 
            writer.writerow({'Indicator':url , 'Type':'URL' , 'VT_Malicious': urls[url][0] ,
                             'VT_Suspicious':urls[url][1] , 'Abuse_Score':default_value , 
                             'Country': default_value , 'ISP':default_value , 'Final_Decision': urls[url][3] })