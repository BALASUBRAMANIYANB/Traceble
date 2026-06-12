import os
import winreg
import datetime
from typing import List, Dict

def parse_registry(path: str) -> List[Dict]:
    """
    Parse Windows Registry artifacts to extract system configuration and user activity.
    Returns a list of events with registry modifications and system settings.
    """
    events = []
    
    try:
        # Parse common registry keys for forensic evidence
        registry_keys = [
            {
                'key': winreg.HKEY_LOCAL_MACHINE,
                'subkey': r'SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                'event_type': 'persistence',
                'description': 'Program set to run at startup'
            },
            {
                'key': winreg.HKEY_LOCAL_MACHINE,
                'subkey': r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                'event_type': 'software_install',
                'description': 'Software installation record'
            },
            {
                'key': winreg.HKEY_CURRENT_USER,
                'subkey': r'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs',
                'event_type': 'user_activity',
                'description': 'Recent document access'
            }
        ]
        
        for reg_info in registry_keys:
            try:
                with winreg.OpenKey(reg_info['key'], reg_info['subkey']) as key:
                    # Enumerate values in this registry key
                    i = 0
                    while True:
                        try:
                            name, value, reg_type = winreg.EnumValue(key, i)
                            
                            events.append({
                                'timestamp': datetime.datetime.now().isoformat(),
                                'event_type': reg_info['event_type'],
                                'source': 'registry',
                                'description': f"{reg_info['description']}: {name}",
                                'artifact': reg_info['subkey'],
                                'severity': 'medium' if reg_info['event_type'] == 'persistence' else 'info',
                                'registry_key': reg_info['subkey'],
                                'registry_value': name,
                                'registry_data': str(value)[:100]  # Truncate long values
                            })
                            i += 1
                        except OSError:
                            break
                            
            except OSError:
                # Registry key doesn't exist or access denied
                continue
                
    except Exception as e:
        print(f"Error parsing registry: {e}")
    
    return events

def parse_registry_hive(hive_path: str) -> List[Dict]:
    """
    Parse exported registry hive files (.reg or .hive).
    Extracts registry keys, values, and timestamps for forensic analysis.
    """
    events = []
    
    if not os.path.exists(hive_path):
        return events
    
    try:
        # Parse .reg files (Windows registry export format)
        if hive_path.endswith('.reg'):
            with open(hive_path, 'r', encoding='utf-16le') as f:
                content = f.read()
            
            # Parse registry keys and values
            lines = content.split('\n')
            current_key = None
            
            for line in lines:
                line = line.strip()
                
                # Skip empty lines and comments
                if not line or line.startswith(';'):
                    continue
                
                # Parse key headers
                if line.startswith('[') and line.endswith(']'):
                    current_key = line[1:-1]  # Remove brackets
                    
                    # Determine event type based on key path
                    event_type = 'registry_modification'
                    severity = 'info'
                    
                    if 'Run' in current_key:
                        event_type = 'persistence'
                        severity = 'medium'
                    elif 'Uninstall' in current_key:
                        event_type = 'software_install'
                    elif 'RecentDocs' in current_key:
                        event_type = 'user_activity'
                    
                    events.append({
                        'timestamp': datetime.datetime.now().isoformat(),
                        'event_type': event_type,
                        'source': 'registry_export',
                        'description': f'Registry key found: {current_key}',
                        'artifact': os.path.basename(hive_path),
                        'severity': severity,
                        'registry_key': current_key,
                        'file_size': os.path.getsize(hive_path)
                    })
                
                # Parse value assignments
                elif current_key and '=' in line:
                    # Extract value name and data
                    if '"' in line:
                        parts = line.split('=', 1)
                        value_name = parts[0].strip('"')
                        value_data = parts[1].strip()
                        
                        # Clean up value data
                        if value_data.startswith('"') and value_data.endswith('"'):
                            value_data = value_data[1:-1]
                        
                        # Flag suspicious registry values
                        if any(suspicious in value_name.lower() for suspicious in ['cmd', 'powershell', 'wscript', 'rundll']):
                            severity = 'high'
                            event_type = 'suspicious_registry_value'
                        else:
                            severity = 'medium'
                            event_type = 'registry_value_modified'
                        
                        events.append({
                            'timestamp': datetime.datetime.now().isoformat(),
                            'event_type': event_type,
                            'source': 'registry_export',
                            'description': f'Registry value: {value_name} = {value_data[:50]}...',
                            'artifact': os.path.basename(hive_path),
                            'severity': severity,
                            'registry_key': current_key,
                            'registry_value': value_name,
                            'registry_data': value_data[:100]  # Truncate long values
                        })
        
        # Parse .hive files (offline registry analysis)
        elif hive_path.endswith('.hive'):
            # For hive files, we'll note their existence and size
            # Full hive parsing requires specialized libraries like python-registry
            events.append({
                'timestamp': datetime.datetime.now().isoformat(),
                'event_type': 'registry_hive',
                'source': 'registry_export',
                'description': f'Registry hive file available for analysis: {os.path.basename(hive_path)}',
                'artifact': os.path.basename(hive_path),
                'severity': 'info',
                'file_size': os.path.getsize(hive_path),
                'note': 'Hive file requires specialized parsing tools'
            })
                
    except Exception as e:
        print(f"Error parsing registry hive: {e}")
    
    return events
