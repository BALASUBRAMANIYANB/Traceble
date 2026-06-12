from browser_history import get_history
import os

def parse_browser(path: str = None) -> list:
    events = []
    # Note: `browser-history` automatically targets the default OS installation paths.
    # The `path` parameter can be used to scan offline copies in `data/raw/` if we manually copy sqlite files.
    # For automated local collection, we just hit `get_history()`.
    
    try:
        outputs = get_history()
        histories = outputs.histories  # list of tuples (datetime, url)
        
        # Example suspicious domains
        suspicious_domains = ['ngrok.io', 'pastebin.com', 'anonfiles.com', 'github.com/EmpireProject', 'megaupload.com', 'hackthebox.eu']
        
        for dt, url in histories:
            is_suspicious = any(domain in url for domain in suspicious_domains)
            events.append({
                'timestamp': dt.strftime('%Y-%m-%dT%H:%M:%S'),
                'source': 'browser_history',
                'event_type': 'suspicious_url_visit' if is_suspicious else 'url_visit',
                'description': f'Visited: {url[:100]}...',
                'raw': {'url': url}
            })
            
    except Exception as e:
        print(f"[Browser Parser] Error loading browser history: {e}")
        
    print(f'[Browser Parser] Extracted {len(events)} browser events.')
    return events
