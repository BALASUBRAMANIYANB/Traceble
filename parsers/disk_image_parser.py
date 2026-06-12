import os
import struct
import datetime
from typing import List, Dict
import subprocess
import tempfile

def parse_disk_image(image_path: str) -> List[Dict]:
    """
    Parse forensic disk images (.dd, .img, .E01) to extract filesystem artifacts.
    Uses basic carving techniques to find files and patterns without specialized tools.
    """
    events = []
    
    if not os.path.exists(image_path):
        return events
    
    try:
        file_size = os.path.getsize(image_path)
        
        # Basic disk image analysis
        events.append({
            'timestamp': datetime.datetime.now().isoformat(),
            'event_type': 'disk_image_analysis',
            'source': 'disk_image',
            'description': f'Disk image analyzed: {os.path.basename(image_path)}',
            'artifact': os.path.basename(image_path),
            'severity': 'info',
            'file_size': file_size,
            'image_type': 'forensic_image'
        })
        
        # Check if we have access to forensic tools
        has_sleuthkit = check_tool_available('fls')
        has autopsy = check_tool_available('autopsy')
        
        if has_sleuthkit:
            events.extend(parse_with_sleuthkit(image_path))
        else:
            # Fallback to basic carving
            events.extend(basic_file_carving(image_path))
        
        # Look for common forensic artifacts in the image
        events.extend(carve_artifacts(image_path))
        
    except Exception as e:
        print(f"Error parsing disk image: {e}")
    
    return events

def check_tool_available(tool_name: str) -> bool:
    """Check if a forensic tool is available in the system."""
    try:
        result = subprocess.run([tool_name, '--version'], 
                              capture_output=True, text=True, timeout=10)
        return result.returncode == 0
    except:
        return False

def parse_with_sleuthkit(image_path: str) -> List[Dict]:
    """Parse disk image using The Sleuth Kit tools."""
    events = []
    
    try:
        # Try to list filesystem structures
        with tempfile.NamedTemporaryFile(mode='w+', delete=False) as temp_file:
            temp_file_path = temp_file.name
        
        try:
            # Use fls to list files
            result = subprocess.run(['fls', '-r', image_path], 
                                  capture_output=True, text=True, timeout=60)
            
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if line.strip():
                        events.append({
                            'timestamp': datetime.datetime.now().isoformat(),
                            'event_type': 'file_in_image',
                            'source': 'disk_image',
                            'description': f'File found in image: {line.strip()}',
                            'artifact': os.path.basename(image_path),
                            'severity': 'info',
                            'file_path': line.strip(),
                            'analysis_method': 'sleuthkit'
                        })
            
            # Use istat to get inode information for suspicious files
            suspicious_files = ['pagefile.sys', 'hiberfil.sys', 'swapfile.sys', '$MFT', '$LogFile']
            
            for suspicious in suspicious_files:
                result = subprocess.run(['fls', image_path], 
                                      capture_output=True, text=True, timeout=30)
                if suspicious in result.stdout:
                    events.append({
                        'timestamp': datetime.datetime.now().isoformat(),
                        'event_type': 'suspicious_file_in_image',
                        'source': 'disk_image',
                        'description': f'Suspicious system file found: {suspicious}',
                        'artifact': os.path.basename(image_path),
                        'severity': 'medium',
                        'suspicious_file': suspicious,
                        'analysis_method': 'sleuthkit'
                    })
        
        finally:
            if os.path.exists(temp_file_path):
                os.unlink(temp_file_path)
                
    except Exception as e:
        print(f"Error using Sleuth Kit: {e}")
    
    return events

def basic_file_carving(image_path: str) -> List[Dict]:
    """Basic file carving from disk image without specialized tools."""
    events = []
    
    try:
        # Read first 10MB for pattern matching
        with open(image_path, 'rb') as f:
            data = f.read(min(10*1024*1024, os.path.getsize(image_path)))
        
        # Look for common file signatures
        file_signatures = {
            b'\x50\x4B\x03\x04': 'ZIP archive',
            b'\x50\x4B\x05\x06': 'ZIP archive (empty)',
            b'\x50\x4B\x07\x08': 'ZIP archive (spanned)',
            b'\xD0\xCF\x11\xE0': 'Microsoft Office',
            b'\x25\x50\x44\x46': 'PDF document',
            b'\x89\x50\x4E\x47': 'PNG image',
            b'\xFF\xD8\xFF': 'JPEG image',
            b'\x47\x49\x46\x38': 'GIF image',
            b'\x7F\x45\x4C\x46': 'Linux executable',
            b'\x4D\x5A': 'Windows executable',
        }
        
        for signature, file_type in file_signatures.items():
            offset = data.find(signature)
            if offset != -1:
                events.append({
                    'timestamp': datetime.datetime.now().isoformat(),
                    'event_type': 'file_signature_found',
                    'source': 'disk_image',
                    'description': f'{file_type} signature found at offset {offset}',
                    'artifact': os.path.basename(image_path),
                    'severity': 'info',
                    'file_type': file_type,
                    'offset': offset,
                    'analysis_method': 'carving'
                })
        
        # Look for text patterns and potential evidence
        text_data = data.decode('utf-8', errors='ignore')
        
        # Search for common evidence patterns
        evidence_patterns = [
            r'password',
            r'username',
            r'login',
            r'admin',
            r'root',
            r'secret',
            r'key',
            r'token',
            r'http[s]?://[^\s]+',
            r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
        ]
        
        import re
        for pattern in evidence_patterns:
            matches = re.findall(pattern, text_data, re.IGNORECASE)
            for match in matches[:5]:  # Limit to first 5 matches per pattern
                events.append({
                    'timestamp': datetime.datetime.now().isoformat(),
                    'event_type': 'evidence_pattern_found',
                    'source': 'disk_image',
                    'description': f'Evidence pattern found: {pattern} -> {match[:50]}...',
                    'artifact': os.path.basename(image_path),
                    'severity': 'medium' if pattern.startswith('http') else 'info',
                    'pattern': pattern,
                    'match': match[:100],
                    'analysis_method': 'carving'
                })
    
    except Exception as e:
        print(f"Error in basic file carving: {e}")
    
    return events

def carve_artifacts(image_path: str) -> List[Dict]:
    """Carve specific forensic artifacts from disk image."""
    events = []
    
    try:
        # Look for Windows registry patterns
        with open(image_path, 'rb') as f:
            data = f.read(min(50*1024*1024, os.path.getsize(image_path)))  # Read first 50MB
        
        # Registry hive signatures
        registry_signatures = [
            b'regf',  # Registry file signature
            b'CREG',  # Registry signature
        ]
        
        for signature in registry_signatures:
            offset = data.find(signature)
            if offset != -1:
                events.append({
                    'timestamp': datetime.datetime.now().isoformat(),
                    'event_type': 'registry_hive_found',
                    'source': 'disk_image',
                    'description': f'Registry hive signature found at offset {offset}',
                    'artifact': os.path.basename(image_path),
                    'severity': 'high',
                    'offset': offset,
                    'artifact_type': 'registry_hive',
                    'analysis_method': 'carving'
                })
        
        # Look for event log patterns
        event_log_patterns = [
            b'EvtX',  # Event log signature
            b'EvtX\x00\x00\x00',
        ]
        
        for pattern in event_log_patterns:
            offset = data.find(pattern)
            if offset != -1:
                events.append({
                    'timestamp': datetime.datetime.now().isoformat(),
                    'event_type': 'event_log_found',
                    'source': 'disk_image',
                    'description': f'Event log signature found at offset {offset}',
                    'artifact': os.path.basename(image_path),
                    'severity': 'high',
                    'offset': offset,
                    'artifact_type': 'event_log',
                    'analysis_method': 'carving'
                })
        
        # Look for prefetch signatures
        prefetch_signature = b'SCCA'
        offset = data.find(prefetch_signature)
        if offset != -1:
            events.append({
                'timestamp': datetime.datetime.now().isoformat(),
                'event_type': 'prefetch_found',
                'source': 'disk_image',
                'description': f'Prefetch signature found at offset {offset}',
                'artifact': os.path.basename(image_path),
                'severity': 'medium',
                'offset': offset,
                'artifact_type': 'prefetch',
                'analysis_method': 'carving'
            })
    
    except Exception as e:
        print(f"Error carving artifacts: {e}")
    
    return events

def mount_disk_image(image_path: str, mount_point: str = None) -> str:
    """
    Attempt to mount disk image for analysis (requires admin privileges).
    Returns mount point path or None if failed.
    """
    if mount_point is None:
        mount_point = tempfile.mkdtemp(prefix='traceback_mount_')
    
    try:
        # Try different mounting methods based on OS
        if os.name == 'nt':  # Windows
            # Use OSFMount or similar tools would go here
            pass
        else:  # Linux/Unix
            # Try to mount as loop device
            subprocess.run(['sudo', 'mount', '-o', 'loop', 'ro', image_path, mount_point], 
                          check=True, timeout=30)
            return mount_point
    
    except Exception as e:
        print(f"Error mounting disk image: {e}")
        if os.path.exists(mount_point):
            os.rmdir(mount_point)
        return None
    
    return mount_point

def unmount_disk_image(mount_point: str):
    """Unmount disk image."""
    try:
        if os.path.exists(mount_point):
            if os.name != 'nt':  # Linux/Unix
                subprocess.run(['sudo', 'umount', mount_point], timeout=10)
            os.rmdir(mount_point)
    except Exception as e:
        print(f"Error unmounting disk image: {e}")
