import requests, os
from dotenv import load_dotenv
load_dotenv()

ABUSE_KEY = os.getenv('ABUSEIPDB_KEY','')
VT_KEY    = os.getenv('VIRUSTOTAL_KEY','')

def check_ip(ip: str) -> dict:
    if not ABUSE_KEY or ip in ('0.0.0.0','127.0.0.1','::'):
        return {}
    try:
        r = requests.get(
            'https://api.abuseipdb.com/api/v2/check',
            headers={'Key': ABUSE_KEY, 'Accept':'application/json'},
            params={'ipAddress': ip, 'maxAgeInDays': 90},
            timeout=5
        )
        data = r.json().get('data',{})
        return {
            'abuse_score':   data.get('abuseConfidenceScore',0),
            'country':       data.get('countryCode',''),
            'isp':           data.get('isp',''),
            'total_reports': data.get('totalReports',0),
            'is_malicious':  data.get('abuseConfidenceScore',0) > 25
        }
    except: return {}

def check_hash(file_hash: str) -> dict:
    if not VT_KEY: return {}
    try:
        r = requests.get(
            f'https://www.virustotal.com/api/v3/files/{file_hash}',
            headers={'x-apikey': VT_KEY},
            timeout=5
        )
        stats = r.json().get('data',{}).get('attributes',{}).get('last_analysis_stats',{})
        return {
            'malicious':   stats.get('malicious',0),
            'suspicious':  stats.get('suspicious',0),
            'clean':       stats.get('undetected',0),
            'is_malicious': stats.get('malicious',0) > 3
        }
    except: return {}

def enrich_timeline(df) -> list:
    if df.empty:
        return []
    
    enriched = []
    ips_checked = {}
    for _, row in df.iterrows():
        record = row.to_dict()
        raw = record.get('raw') or {}
        foreign_ip = raw.get('foreign_ip','')
        if foreign_ip and foreign_ip not in ips_checked:
            intel = check_ip(foreign_ip)
            ips_checked[foreign_ip] = intel
            if intel.get('is_malicious'):
                record['severity']  = 'critical'
                record['flags']     = str(record.get('flags','')) + 'known_malicious_ip '
                record['threat_intel'] = intel
        elif foreign_ip in ips_checked and ips_checked[foreign_ip].get('is_malicious'):
            record['severity']  = 'critical'
            record['flags']     = str(record.get('flags','')) + 'known_malicious_ip '
            record['threat_intel'] = ips_checked[foreign_ip]
        enriched.append(record)
    malicious = sum(1 for e in enriched if e.get('threat_intel',{}).get('is_malicious'))
    print(f'[Enricher] {malicious} events enriched with malicious IP intelligence.')
    return enriched
