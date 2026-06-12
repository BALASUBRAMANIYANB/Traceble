import os
from datetime import datetime

def parse_fs(path: str) -> list:
    events = []
    
    # Safely guard massive scans (e.g., if path is the root directory mapping)
    if not os.path.exists(path):
         return []
         
    # High risk directories usually targeted for initial access or persistence
    targeted_dirs = [
        os.path.join(path, "Users"),
        os.path.join(path, "tmp"),
        os.path.join(path, "Windows", "Temp"),
    ]
    
    # Fallback to local path if none exist as a base
    dirs_to_scan = [d for d in targeted_dirs if os.path.exists(d)]
    if not dirs_to_scan:
        dirs_to_scan = [path]
        
    file_count = 0
    MAX_FILES = 10000 # hard limit to avoid eternal scanning
    
    try:
        for base_dir in dirs_to_scan:
            for root, _, files in os.walk(base_dir):
                for f in files:
                    if file_count >= MAX_FILES:
                         break
                    file_count += 1
                    full_path = os.path.join(root, f)
                    
                    try:
                        stat = os.stat(full_path)
                        modified = datetime.fromtimestamp(stat.st_mtime)
                        created = datetime.fromtimestamp(stat.st_ctime) # Note: ctime is metadata change on Linux, creation on Windows
                        accessed = datetime.fromtimestamp(stat.st_atime)
                        
                        # Detect timestomping: If a file was modified before it was "created" 
                        is_timestomped = modified < created
                        
                        if is_timestomped:
                             events.append({
                                 'timestamp': modified.strftime('%Y-%m-%dT%H:%M:%S'),
                                 'source': 'file_system',
                                 'event_type': 'timestomp_detected',
                                 'description': f'Timestomping anomaly on {f} (M: {modified} < C: {created})',
                                 'raw': {'path': full_path, 'modified': str(modified), 'created': str(created)}
                             })
                        
                        # We won't log EVERY single file creation to avoid timeline pollution
                        # Only log executables or scripts
                        if full_path.endswith(('.exe', '.dll', '.ps1', '.sh', '.bat', '.py')):
                             events.append({
                                 'timestamp': modified.strftime('%Y-%m-%dT%H:%M:%S'),
                                 'source': 'file_system',
                                 'event_type': 'executable_modified',
                                 'description': f'Modified Executable/Script: {full_path}',
                                 'raw': {'path': full_path}
                             })
                    except Exception:
                        pass
                if file_count >= MAX_FILES:
                     break
    except Exception as e:
        print(f"[FS Parser] Error scanning file system: {e}")
        
    print(f'[FS Parser] Extracted {len(events)} file system anomalies/events.')
    return events
