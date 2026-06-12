import os
import subprocess
import json
import datetime
from typing import List, Dict
import tempfile

class VolatilityAnalyzer:
    """Volatility integration for advanced memory forensics."""
    
    def __init__(self):
        self.volatility_path = self._find_volatility()
        self.available = self.volatility_path is not None
    
    def _find_volatility(self) -> str:
        """Find Volatility installation."""
        # Check for volatility3 (new version)
        try:
            result = subprocess.run(['vol', '--version'], 
                                  capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                return 'vol'
        except:
            pass
        
        # Check for volatility2 (legacy version)
        try:
            result = subprocess.run(['volatility', '--version'], 
                                  capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                return 'volatility'
        except:
            pass
        
        return None
    
    def analyze_memory_file(self, memory_file: str, profile: str = None) -> List[Dict]:
        """Perform comprehensive memory analysis using Volatility."""
        events = []
        
        if not self.available:
            events.append({
                'timestamp': datetime.datetime.now().isoformat(),
                'event_type': 'volatility_unavailable',
                'source': 'memory_forensics',
                'description': 'Volatility not available for memory analysis',
                'artifact': os.path.basename(memory_file),
                'severity': 'info'
            })
            return events
        
        if not os.path.exists(memory_file):
            return events
        
        try:
            # Basic memory file info
            file_size = os.path.getsize(memory_file)
            events.append({
                'timestamp': datetime.datetime.now().isoformat(),
                'event_type': 'memory_analysis_started',
                'source': 'volatility',
                'description': f'Starting Volatility analysis of {os.path.basename(memory_file)}',
                'artifact': os.path.basename(memory_file),
                'severity': 'info',
                'file_size': file_size
            })
            
            # Determine profile if not provided
            if profile is None:
                profile = self._determine_profile(memory_file)
            
            if profile:
                # Run various Volatility plugins
                events.extend(self._run_pslist(memory_file, profile))
                events.extend(self._run_netstat(memory_file, profile))
                events.extend(self._run_dlllist(memory_file, profile))
                events.extend(self._run_cmdline(memory_file, profile))
                events.extend(self._run_envars(memory_file, profile))
                events.extend(self._run_handles(memory_file, profile))
            else:
                events.append({
                    'timestamp': datetime.datetime.now().isoformat(),
                    'event_type': 'profile_detection_failed',
                    'source': 'volatility',
                    'description': 'Could not determine memory profile',
                    'artifact': os.path.basename(memory_file),
                    'severity': 'medium'
                })
        
        except Exception as e:
            events.append({
                'timestamp': datetime.datetime.now().isoformat(),
                'event_type': 'volatility_error',
                'source': 'volatility',
                'description': f'Volatility analysis error: {str(e)}',
                'artifact': os.path.basename(memory_file),
                'severity': 'medium'
            })
        
        return events
    
    def _determine_profile(self, memory_file: str) -> str:
        """Determine the appropriate memory profile."""
        try:
            if self.volatility_path == 'vol':
                # Volatility 3 - auto-detect
                result = subprocess.run(['vol', '-f', memory_file, 'windows.info'], 
                                      capture_output=True, text=True, timeout=60)
                if result.returncode == 0:
                    return 'auto'
            else:
                # Volatility 2 - imageinfo
                result = subprocess.run(['volatility', '-f', memory_file, 'imageinfo'], 
                                      capture_output=True, text=True, timeout=60)
                if result.returncode == 0:
                    # Parse output to find suggested profile
                    for line in result.stdout.split('\n'):
                        if 'Suggested Profile(s)' in line:
                            profiles = line.split(':')[1].strip()
                            if profiles:
                                return profiles.split(',')[0].strip()
        except:
            pass
        
        return None
    
    def _run_pslist(self, memory_file: str, profile: str) -> List[Dict]:
        """Run process list analysis."""
        events = []
        
        try:
            if self.volatility_path == 'vol':
                cmd = ['vol', '-f', memory_file, 'windows.pslist']
            else:
                cmd = ['volatility', '-f', memory_file, '--profile', profile, 'pslist']
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            
            if result.returncode == 0:
                processes = self._parse_pslist_output(result.stdout)
                for proc in processes:
                    events.append({
                        'timestamp': datetime.datetime.now().isoformat(),
                        'event_type': 'process_in_memory',
                        'source': 'volatility',
                        'description': f'Process found: {proc["name"]} (PID: {proc["pid"]})',
                        'artifact': os.path.basename(memory_file),
                        'severity': self._assess_process_risk(proc['name']),
                        'process_name': proc['name'],
                        'pid': proc['pid'],
                        'ppid': proc.get('ppid'),
                        'memory_analysis': 'pslist'
                    })
        
        except Exception as e:
            events.append({
                'timestamp': datetime.datetime.now().isoformat(),
                'event_type': 'volatility_pslist_error',
                'source': 'volatility',
                'description': f'PSList error: {str(e)}',
                'artifact': os.path.basename(memory_file),
                'severity': 'low'
            })
        
        return events
    
    def _run_netstat(self, memory_file: str, profile: str) -> List[Dict]:
        """Run network connection analysis."""
        events = []
        
        try:
            if self.volatility_path == 'vol':
                cmd = ['vol', '-f', memory_file, 'windows.netscan']
            else:
                cmd = ['volatility', '-f', memory_file, '--profile', profile, 'netscan']
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            
            if result.returncode == 0:
                connections = self._parse_netstat_output(result.stdout)
                for conn in connections:
                    events.append({
                        'timestamp': datetime.datetime.now().isoformat(),
                        'event_type': 'network_in_memory',
                        'source': 'volatility',
                        'description': f'Network connection: {conn["protocol"]} {conn["local"]}->{conn["remote"]}',
                        'artifact': os.path.basename(memory_file),
                        'severity': self._assess_connection_risk(conn),
                        'protocol': conn['protocol'],
                        'local_address': conn['local'],
                        'remote_address': conn['remote'],
                        'state': conn.get('state'),
                        'pid': conn.get('pid'),
                        'memory_analysis': 'netstat'
                    })
        
        except Exception as e:
            events.append({
                'timestamp': datetime.datetime.now().isoformat(),
                'event_type': 'volatility_netstat_error',
                'source': 'volatility',
                'description': f'Netstat error: {str(e)}',
                'artifact': os.path.basename(memory_file),
                'severity': 'low'
            })
        
        return events
    
    def _run_dlllist(self, memory_file: str, profile: str) -> List[Dict]:
        """Run DLL list analysis."""
        events = []
        
        try:
            if self.volatility_path == 'vol':
                cmd = ['vol', '-f', memory_file, 'windows.dlllist']
            else:
                cmd = ['volatility', '-f', memory_file, '--profile', profile, 'dlllist']
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            
            if result.returncode == 0:
                dlls = self._parse_dlllist_output(result.stdout)
                for dll in dlls:
                    risk = self._assess_dll_risk(dll['name'])
                    if risk != 'info':  # Only log suspicious DLLs
                        events.append({
                            'timestamp': datetime.datetime.now().isoformat(),
                            'event_type': 'dll_in_memory',
                            'source': 'volatility',
                            'description': f'Suspicious DLL loaded: {dll["name"]} in process {dll["process"]}',
                            'artifact': os.path.basename(memory_file),
                            'severity': risk,
                            'dll_name': dll['name'],
                            'process_name': dll['process'],
                            'pid': dll.get('pid'),
                            'memory_analysis': 'dlllist'
                        })
        
        except Exception as e:
            events.append({
                'timestamp': datetime.datetime.now().isoformat(),
                'event_type': 'volatility_dlllist_error',
                'source': 'volatility',
                'description': f'DLLList error: {str(e)}',
                'artifact': os.path.basename(memory_file),
                'severity': 'low'
            })
        
        return events
    
    def _run_cmdline(self, memory_file: str, profile: str) -> List[Dict]:
        """Run command line analysis."""
        events = []
        
        try:
            if self.volatility_path == 'vol':
                cmd = ['vol', '-f', memory_file, 'windows.cmdline']
            else:
                cmd = ['volatility', '-f', memory_file, '--profile', profile, 'cmdline']
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            
            if result.returncode == 0:
                cmdlines = self._parse_cmdline_output(result.stdout)
                for cmd in cmdlines:
                    risk = self._assess_command_risk(cmd['command'])
                    events.append({
                        'timestamp': datetime.datetime.now().isoformat(),
                        'event_type': 'command_in_memory',
                        'source': 'volatility',
                        'description': f'Command line: {cmd["command"][:100]}...',
                        'artifact': os.path.basename(memory_file),
                        'severity': risk,
                        'command': cmd['command'][:200],
                        'pid': cmd.get('pid'),
                        'process_name': cmd.get('process'),
                        'memory_analysis': 'cmdline'
                    })
        
        except Exception as e:
            events.append({
                'timestamp': datetime.datetime.now().isoformat(),
                'event_type': 'volatility_cmdline_error',
                'source': 'volatility',
                'description': f'CmdLine error: {str(e)}',
                'artifact': os.path.basename(memory_file),
                'severity': 'low'
            })
        
        return events
    
    def _run_envars(self, memory_file: str, profile: str) -> List[Dict]:
        """Run environment variables analysis."""
        events = []
        
        try:
            if self.volatility_path == 'vol':
                cmd = ['vol', '-f', memory_file, 'windows.envars']
            else:
                cmd = ['volatility', '-f', memory_file, '--profile', profile, 'envars']
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            
            if result.returncode == 0:
                envars = self._parse_envars_output(result.stdout)
                for env in envars:
                    if self._is_suspicious_envar(env['name'], env['value']):
                        events.append({
                            'timestamp': datetime.datetime.now().isoformat(),
                            'event_type': 'suspicious_envar',
                            'source': 'volatility',
                            'description': f'Suspicious environment variable: {env["name"]}={env["value"][:50]}...',
                            'artifact': os.path.basename(memory_file),
                            'severity': 'medium',
                            'envar_name': env['name'],
                            'envar_value': env['value'][:100],
                            'pid': env.get('pid'),
                            'memory_analysis': 'envars'
                        })
        
        except Exception as e:
            events.append({
                'timestamp': datetime.datetime.now().isoformat(),
                'event_type': 'volatility_envars_error',
                'source': 'volatility',
                'description': f'Envars error: {str(e)}',
                'artifact': os.path.basename(memory_file),
                'severity': 'low'
            })
        
        return events
    
    def _run_handles(self, memory_file: str, profile: str) -> List[Dict]:
        """Run handles analysis."""
        events = []
        
        try:
            if self.volatility_path == 'vol':
                cmd = ['vol', '-f', memory_file, 'windows.handles']
            else:
                cmd = ['volatility', '-f', memory_file, '--profile', profile, 'handles']
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            
            if result.returncode == 0:
                handles = self._parse_handles_output(result.stdout)
                for handle in handles:
                    if self._is_suspicious_handle(handle):
                        events.append({
                            'timestamp': datetime.datetime.now().isoformat(),
                            'event_type': 'suspicious_handle',
                            'source': 'volatility',
                            'description': f'Suspicious handle: {handle["type"]} - {handle["name"][:50]}...',
                            'artifact': os.path.basename(memory_file),
                            'severity': 'medium',
                            'handle_type': handle['type'],
                            'handle_name': handle['name'][:100],
                            'pid': handle.get('pid'),
                            'memory_analysis': 'handles'
                        })
        
        except Exception as e:
            events.append({
                'timestamp': datetime.datetime.now().isoformat(),
                'event_type': 'volatility_handles_error',
                'source': 'volatility',
                'description': f'Handles error: {str(e)}',
                'artifact': os.path.basename(memory_file),
                'severity': 'low'
            })
        
        return events
    
    # Helper methods for parsing Volatility output
    def _parse_pslist_output(self, output: str) -> List[Dict]:
        """Parse pslist output."""
        processes = []
        lines = output.split('\n')
        
        for line in lines:
            if line.strip() and not line.startswith('PID') and not line.startswith('-'):
                parts = line.split()
                if len(parts) >= 4:
                    try:
                        processes.append({
                            'pid': parts[0],
                            'ppid': parts[1],
                            'name': ' '.join(parts[3:])
                        })
                    except:
                        continue
        
        return processes
    
    def _parse_netstat_output(self, output: str) -> List[Dict]:
        """Parse netstat output."""
        connections = []
        lines = output.split('\n')
        
        for line in lines:
            if 'TCP' in line or 'UDP' in line:
                parts = line.split()
                if len(parts) >= 4:
                    connections.append({
                        'protocol': parts[0],
                        'local': parts[1],
                        'remote': parts[2] if len(parts) > 2 else '',
                        'state': parts[3] if len(parts) > 3 else ''
                    })
        
        return connections
    
    def _parse_dlllist_output(self, output: str) -> List[Dict]:
        """Parse dlllist output."""
        dlls = []
        lines = output.split('\n')
        
        current_process = None
        for line in lines:
            if line.startswith('Process') and ':' in line:
                current_process = line.split(':')[1].strip()
            elif current_process and '.dll' in line.lower():
                dlls.append({
                    'process': current_process,
                    'name': line.strip()
                })
        
        return dlls
    
    def _parse_cmdline_output(self, output: str) -> List[Dict]:
        """Parse cmdline output."""
        cmdlines = []
        lines = output.split('\n')
        
        for line in lines:
            if line.strip() and not line.startswith('Process'):
                parts = line.split(':', 1)
                if len(parts) == 2:
                    cmdlines.append({
                        'process': parts[0].strip(),
                        'command': parts[1].strip()
                    })
        
        return cmdlines
    
    def _parse_envars_output(self, output: str) -> List[Dict]:
        """Parse envars output."""
        envars = []
        lines = output.split('\n')
        
        for line in lines:
            if '=' in line and not line.startswith('Process'):
                parts = line.split('=', 1)
                if len(parts) == 2:
                    envars.append({
                        'name': parts[0].strip(),
                        'value': parts[1].strip()
                    })
        
        return envars
    
    def _parse_handles_output(self, output: str) -> List[Dict]:
        """Parse handles output."""
        handles = []
        lines = output.split('\n')
        
        for line in lines:
            if line.strip() and not line.startswith('PID'):
                parts = line.split()
                if len(parts) >= 3:
                    handles.append({
                        'type': parts[1],
                        'name': ' '.join(parts[2:])
                    })
        
        return handles
    
    # Risk assessment methods
    def _assess_process_risk(self, process_name: str) -> str:
        """Assess risk level of a process."""
        suspicious_processes = [
            'powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe',
            'rundll32.exe', 'regsvr32.exe', 'mshta.exe'
        ]
        
        process_lower = process_name.lower()
        if any(susp in process_lower for susp in suspicious_processes):
            return 'high'
        elif 'system' in process_lower or 'service' in process_lower:
            return 'medium'
        else:
            return 'info'
    
    def _assess_connection_risk(self, connection: Dict) -> str:
        """Assess risk level of network connection."""
        remote = connection.get('remote', '')
        
        # Check for suspicious ports
        suspicious_ports = ['4444', '5555', '6666', '7777', '8888', '9999', '12345']
        for port in suspicious_ports:
            if f':{port}' in remote:
                return 'high'
        
        # Check for external IPs
        if remote and not remote.startswith('127.') and not remote.startswith('192.168.') and not remote.startswith('10.'):
            return 'medium'
        
        return 'info'
    
    def _assess_dll_risk(self, dll_name: str) -> str:
        """Assess risk level of a DLL."""
        suspicious_dlls = [
            'kernel32.dll', 'ntdll.dll', 'user32.dll', 'advapi32.dll'
        ]
        
        dll_lower = dll_name.lower()
        if any(susp in dll_lower for susp in suspicious_dlls):
            return 'medium'  # Common system DLLs
        elif 'temp' in dll_lower or 'cache' in dll_lower:
            return 'high'  # Suspicious location
        else:
            return 'info'
    
    def _assess_command_risk(self, command: str) -> str:
        """Assess risk level of command."""
        command_lower = command.lower()
        
        suspicious_patterns = [
            'powershell -enc', 'powershell -e', 'cmd.exe /c',
            'rundll32.exe', 'regsvr32.exe', 'mshta.exe',
            '-nop -w hidden', 'downloadstring', 'invoke-expression'
        ]
        
        for pattern in suspicious_patterns:
            if pattern in command_lower:
                return 'high'
        
        return 'info'
    
    def _is_suspicious_envar(self, name: str, value: str) -> bool:
        """Check if environment variable is suspicious."""
        suspicious_names = ['password', 'key', 'secret', 'token', 'credential']
        suspicious_values = ['http://', 'ftp://', 'base64', 'encoded']
        
        name_lower = name.lower()
        value_lower = value.lower()
        
        return (any(susp in name_lower for susp in suspicious_names) or
                any(susp in value_lower for susp in suspicious_values))
    
    def _is_suspicious_handle(self, handle: Dict) -> bool:
        """Check if handle is suspicious."""
        handle_type = handle.get('type', '').lower()
        handle_name = handle.get('name', '').lower()
        
        suspicious_types = ['file', 'key', 'process', 'thread']
        suspicious_names = ['temp', 'cache', 'download', 'malware']
        
        return (handle_type in suspicious_types and
                any(susp in handle_name for susp in suspicious_names))

def analyze_memory_with_volatility(memory_file: str) -> List[Dict]:
    """Convenience function to analyze memory file with Volatility."""
    analyzer = VolatilityAnalyzer()
    return analyzer.analyze_memory_file(memory_file)
