import os
import struct
import datetime
from typing import List, Dict
import re

def parse_hibernation_file(hiber_file: str) -> List[Dict]:
    """
    Parse Windows hibernation file (hiberfil.sys) to extract memory artifacts.
    Extracts process information, network connections, and suspicious patterns.
    """
    events = []
    
    if not os.path.exists(hiber_file):
        return events
    
    try:
        file_size = os.path.getsize(hiber_file)
        
        # Basic hibernation file analysis
        events.append({
            'timestamp': datetime.datetime.now().isoformat(),
            'event_type': 'memory_forensics',
            'source': 'hibernation_file',
            'description': f'Hibernation file analyzed: {os.path.basename(hiber_file)}',
            'artifact': os.path.basename(hiber_file),
            'severity': 'info',
            'file_size': file_size,
            'analysis_type': 'hibernation'
        })
        
        # Search for common memory patterns
        with open(hiber_file, 'rb') as f:
            data = f.read(min(file_size, 1024*1024))  # Read first 1MB for pattern matching
            
            # Search for process names
            process_patterns = [
                b'powershell.exe',
                b'cmd.exe',
                b'wscript.exe',
                b'cscript.exe',
                b'rundll32.exe',
                b'regedit.exe',
                b'taskmgr.exe'
            ]
            
            for pattern in process_patterns:
                if pattern in data:
                    process_name = pattern.decode('utf-8', errors='ignore')
                    events.append({
                        'timestamp': datetime.datetime.now().isoformat(),
                        'event_type': 'process_in_memory',
                        'source': 'hibernation_file',
                        'description': f'Process found in memory: {process_name}',
                        'artifact': os.path.basename(hiber_file),
                        'severity': 'medium' if process_name in ['powershell.exe', 'cmd.exe', 'wscript.exe'] else 'info',
                        'process_name': process_name,
                        'memory_type': 'hibernation'
                    })
            
            # Search for suspicious URLs and IPs
            url_pattern = rb'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
            ip_pattern = rb'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
            
            urls = re.findall(url_pattern, data)
            ips = re.findall(ip_pattern, data)
            
            for url in urls[:10]:  # Limit to first 10 findings
                url_str = url.decode('utf-8', errors='ignore')
                if len(url_str) > 10:  # Filter out short matches
                    events.append({
                        'timestamp': datetime.datetime.now().isoformat(),
                        'event_type': 'url_in_memory',
                        'source': 'hibernation_file',
                        'description': f'URL found in memory: {url_str[:50]}...',
                        'artifact': os.path.basename(hiber_file),
                        'severity': 'medium',
                        'url': url_str[:100],
                        'memory_type': 'hibernation'
                    })
            
            for ip in ips[:10]:  # Limit to first 10 findings
                ip_str = ip.decode('utf-8', errors='ignore')
                if not ip_str.startswith('127.') and not ip_str.startswith('192.168.'):
                    events.append({
                        'timestamp': datetime.datetime.now().isoformat(),
                        'event_type': 'ip_in_memory',
                        'source': 'hibernation_file',
                        'description': f'External IP found in memory: {ip_str}',
                        'artifact': os.path.basename(hiber_file),
                        'severity': 'medium',
                        'ip_address': ip_str,
                        'memory_type': 'hibernation'
                    })
        
    except Exception as e:
        print(f"Error parsing hibernation file: {e}")
    
    return events

def parse_crash_dump(dump_file: str) -> List[Dict]:
    """
    Parse Windows crash dump files (.dmp) to extract memory artifacts.
    Analyzes crash dumps for process information and suspicious activities.
    """
    events = []
    
    if not os.path.exists(dump_file):
        return events
    
    try:
        file_size = os.path.getsize(dump_file)
        
        # Basic crash dump analysis
        events.append({
            'timestamp': datetime.datetime.now().isoformat(),
            'event_type': 'memory_forensics',
            'source': 'crash_dump',
            'description': f'Crash dump analyzed: {os.path.basename(dump_file)}',
            'artifact': os.path.basename(dump_file),
            'severity': 'info',
            'file_size': file_size,
            'analysis_type': 'crash_dump'
        })
        
        # Search for crash-related information
        with open(dump_file, 'rb') as f:
            data = f.read(min(file_size, 512*1024))  # Read first 512KB
            
            # Look for exception codes and process information
            text_data = data.decode('utf-8', errors='ignore')
            
            # Search for exception codes
            exception_patterns = [
                r'0xC0000005',  # Access violation
                r'0xC0000008',  # Invalid handle
                r'0xC0000094',  # Integer overflow
                r'0xC00000FD',  # Stack overflow
            ]
            
            for pattern in exception_patterns:
                if re.search(pattern, text_data):
                    events.append({
                        'timestamp': datetime.datetime.now().isoformat(),
                        'event_type': 'system_crash',
                        'source': 'crash_dump',
                        'description': f'Exception found in crash dump: {pattern}',
                        'artifact': os.path.basename(dump_file),
                        'severity': 'high',
                        'exception_code': pattern,
                        'memory_type': 'crash_dump'
                    })
            
            # Search for process names in dump
            process_names = re.findall(r'([a-zA-Z0-9_\-]+\.exe)', text_data)
            unique_processes = list(set(process_names))
            
            for process in unique_processes[:20]:  # Limit to first 20 unique processes
                events.append({
                    'timestamp': datetime.datetime.now().isoformat(),
                    'event_type': 'process_in_crash',
                    'source': 'crash_dump',
                    'description': f'Process found in crash dump: {process}',
                    'artifact': os.path.basename(dump_file),
                    'severity': 'medium',
                    'process_name': process,
                    'memory_type': 'crash_dump'
                })
        
    except Exception as e:
        print(f"Error parsing crash dump: {e}")
    
    return events

def analyze_memory_artifacts(memory_dir: str) -> List[Dict]:
    """
    Analyze all memory artifacts in a directory.
    """
    all_events = []
    
    if not os.path.exists(memory_dir):
        return all_events
    
    # Find hibernation files
    for root, dirs, files in os.walk(memory_dir):
        for file in files:
            file_path = os.path.join(root, file)
            
            if file.lower() == 'hiberfil.sys':
                all_events.extend(parse_hibernation_file(file_path))
            elif file.lower().endswith('.dmp'):
                all_events.extend(parse_crash_dump(file_path))
    
    return all_events
