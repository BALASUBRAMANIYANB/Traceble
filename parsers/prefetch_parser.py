import os
import struct
import datetime
from typing import List, Dict

def parse_prefetch(path: str) -> List[Dict]:
    """
    Parse Windows prefetch files (.pf) to extract execution history.
    Returns a list of events with execution timestamps and program information.
    """
    events = []
    
    if not os.path.exists(path):
        return events
    
    try:
        for pf_file in os.listdir(path):
            if pf_file.endswith('.pf'):
                pf_path = os.path.join(path, pf_file)
                try:
                    with open(pf_path, 'rb') as f:
                        # Read prefetch file header (Windows 10+ format)
                        data = f.read(1024)  # Read first 1KB for header
                        
                        # Look for executable name (first part of filename before .pf and hash)
                        exe_name = pf_file.replace('.pf', '')
                        if '-' in exe_name:
                            exe_name = exe_name.split('-')[0]
                        
                        # Extract last execution time from file metadata
                        stat = os.stat(pf_path)
                        last_run = datetime.datetime.fromtimestamp(stat.st_mtime)
                        
                        events.append({
                            'timestamp': last_run.isoformat(),
                            'event_type': 'program_execution',
                            'source': 'prefetch',
                            'description': f'Program executed: {exe_name}',
                            'artifact': pf_file,
                            'severity': 'info',
                            'executable': exe_name,
                            'file_size': stat.st_size,
                            'run_count': 1  # Simplified - actual count requires complex parsing
                        })
                        
                except Exception as e:
                    # Skip corrupted prefetch files
                    continue
                    
    except Exception as e:
        print(f"Error parsing prefetch files: {e}")
    
    return events
