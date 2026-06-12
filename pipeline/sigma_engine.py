import os
import re
import yaml
import json
from typing import List, Dict, Any
import pandas as pd
from datetime import datetime

class SigmaRuleEngine:
    """Sigma rule engine for detecting threats in event timelines."""
    
    def __init__(self, sigma_rules_dir: str = None):
        self.rules = []
        self.sigma_rules_dir = sigma_rules_dir or os.path.join(os.path.dirname(__file__), '..', 'sigma_rules')
        self.load_default_rules()
    
    def load_default_rules(self):
        """Load default Sigma rules for common threats."""
        # Built-in Sigma rules for common attack patterns
        default_rules = [
            {
                'title': 'Suspicious PowerShell Command',
                'id': 'sigma_rule_001',
                'description': 'Detects suspicious PowerShell execution patterns',
                'level': 'high',
                'detection': {
                    'condition': 'selection',
                    'selection': {
                        'event_type': 'shell_command',
                        'description': '*powershell* -enc*',
                        'source': '*bash_history'
                    }
                },
                'mitre': ['T1059.001']
            },
            {
                'title': 'Failed Login Brute Force',
                'id': 'sigma_rule_002',
                'description': 'Detects multiple failed login attempts',
                'level': 'high',
                'detection': {
                    'condition': 'selection',
                    'selection': {
                        'event_type': 'login_failed',
                        'source': 'auth.log'
                    }
                },
                'mitre': ['T1110']
            },
            {
                'title': 'Audit Log Cleared',
                'id': 'sigma_rule_003',
                'description': 'Detects audit log clearing activities',
                'level': 'critical',
                'detection': {
                    'condition': 'selection',
                    'selection': {
                        'event_type': 'audit_log_cleared'
                    }
                },
                'mitre': ['T1070.001']
            },
            {
                'title': 'Suspicious Registry Run Key',
                'id': 'sigma_rule_004',
                'description': 'Detects suspicious entries in registry Run keys',
                'level': 'medium',
                'detection': {
                    'condition': 'selection',
                    'selection': {
                        'event_type': 'persistence',
                        'source': 'registry'
                    }
                },
                'mitre': ['T1547.001']
            },
            {
                'title': 'Suspicious Network Connection',
                'id': 'sigma_rule_005',
                'description': 'Detects connections to suspicious ports',
                'level': 'medium',
                'detection': {
                    'condition': 'selection',
                    'selection': {
                        'event_type': 'suspicious_connection',
                        'source': 'netstat'
                    }
                },
                'mitre': ['T1071']
            },
            {
                'title': 'Scheduled Task Created',
                'id': 'sigma_rule_006',
                'description': 'Detects creation of scheduled tasks',
                'level': 'medium',
                'detection': {
                    'condition': 'selection',
                    'selection': {
                        'event_type': 'scheduled_task_created'
                    }
                },
                'mitre': ['T1053.005']
            },
            {
                'title': 'User Account Created',
                'id': 'sigma_rule_007',
                'description': 'Detects new user account creation',
                'level': 'medium',
                'detection': {
                    'condition': 'selection',
                    'selection': {
                        'event_type': 'account_created'
                    }
                },
                'mitre': ['T1136.001']
            },
            {
                'title': 'Suspicious Process Execution',
                'id': 'sigma_rule_008',
                'description': 'Detects execution of suspicious processes',
                'level': 'high',
                'detection': {
                    'condition': 'selection',
                    'selection': {
                        'event_type': 'program_execution',
                        'description': '*cmd.exe* or *powershell.exe* or *wscript.exe*'
                    }
                },
                'mitre': ['T1059']
            },
            {
                'title': 'Off-Hours Activity',
                'id': 'sigma_rule_009',
                'description': 'Detects activity during unusual hours (10 PM - 6 AM)',
                'level': 'medium',
                'detection': {
                    'condition': 'selection',
                    'selection': {
                        'timestamp': '*'
                    }
                },
                'mitre': ['T1020']
            },
            {
                'title': 'Memory Forensics Evidence',
                'id': 'sigma_rule_010',
                'description': 'Detects evidence from memory analysis',
                'level': 'high',
                'detection': {
                    'condition': 'selection',
                    'selection': {
                        'event_type': 'process_in_memory'
                    }
                },
                'mitre': ['T1055']
            }
        ]
        
        self.rules = default_rules
    
    def load_sigma_rules_from_file(self, rules_file: str):
        """Load Sigma rules from YAML file."""
        try:
            with open(rules_file, 'r') as f:
                rules_data = yaml.safe_load(f)
                
            if isinstance(rules_data, list):
                self.rules.extend(rules_data)
            elif isinstance(rules_data, dict) and 'rules' in rules_data:
                self.rules.extend(rules_data['rules'])
                
        except Exception as e:
            print(f"Error loading Sigma rules from {rules_file}: {e}")
    
    def match_events_against_rules(self, events: List[Dict]) -> List[Dict]:
        """Match events against Sigma rules and return matches."""
        matches = []
        
        for event in events:
            for rule in self.rules:
                if self._match_event_to_rule(event, rule):
                    match = {
                        'timestamp': event.get('timestamp', datetime.now().isoformat()),
                        'event_type': 'sigma_rule_match',
                        'source': 'sigma_engine',
                        'description': f"Sigma rule triggered: {rule['title']}",
                        'severity': self._map_sigma_level(rule.get('level', 'medium')),
                        'sigma_rule_id': rule['id'],
                        'sigma_rule_title': rule['title'],
                        'sigma_rule_description': rule['description'],
                        'sigma_level': rule.get('level', 'medium'),
                        'mitre_techniques': rule.get('mitre', []),
                        'original_event': event,
                        'rule_details': rule
                    }
                    matches.append(match)
        
        return matches
    
    def _match_event_to_rule(self, event: Dict, rule: Dict) -> bool:
        """Check if an event matches a Sigma rule."""
        try:
            detection = rule.get('detection', {})
            condition = detection.get('condition', 'selection')
            selection = detection.get('selection', {})
            
            if condition == 'selection':
                return self._match_selection(event, selection)
            else:
                # Handle more complex conditions (simplified)
                return self._match_selection(event, selection)
                
        except Exception as e:
            print(f"Error matching event to rule: {e}")
            return False
    
    def _match_selection(self, event: Dict, selection: Dict) -> bool:
        """Match event against selection criteria."""
        for key, value in selection.items():
            if key not in event:
                return False
            
            event_value = str(event[key]).lower()
            
            if isinstance(value, str):
                # Handle wildcard patterns
                if '*' in value:
                    pattern = value.replace('*', '.*').lower()
                    if not re.search(pattern, event_value):
                        return False
                else:
                    if value.lower() not in event_value:
                        return False
            elif isinstance(value, dict):
                # Handle nested conditions
                if not self._match_selection(event, value):
                    return False
            elif isinstance(value, list):
                # Handle multiple possible values
                if not any(str(v).lower() in event_value for v in value):
                    return False
        
        return True
    
    def _map_sigma_level(self, sigma_level: str) -> str:
        """Map Sigma severity levels to TraceBack severity levels."""
        mapping = {
            'critical': 'critical',
            'high': 'high',
            'medium': 'medium',
            'low': 'info',
            'informational': 'info'
        }
        return mapping.get(sigma_level.lower(), 'medium')
    
    def analyze_timeline(self, df: pd.DataFrame) -> pd.DataFrame:
        """Analyze timeline with Sigma rules and return enriched dataframe."""
        if df.empty:
            return df
        
        # Convert dataframe to list of events
        events = df.to_dict('records')
        
        # Match events against Sigma rules
        sigma_matches = self.match_events_against_rules(events)
        
        # Create dataframe from Sigma matches
        if sigma_matches:
            sigma_df = pd.DataFrame(sigma_matches)
            
            # Combine original events with Sigma matches
            combined_df = pd.concat([df, sigma_df], ignore_index=True)
            
            # Sort by timestamp
            if 'timestamp' in combined_df.columns:
                combined_df['timestamp'] = pd.to_datetime(combined_df['timestamp'], errors='coerce')
                combined_df = combined_df.sort_values('timestamp').reset_index(drop=True)
                combined_df['timestamp'] = combined_df['timestamp'].dt.strftime('%Y-%m-%dT%H:%M:%S')
            
            return combined_df
        
        return df
    
    def generate_sigma_report(self, matches: List[Dict]) -> Dict:
        """Generate a summary report of Sigma rule matches."""
        if not matches:
            return {
                'total_matches': 0,
                'severity_breakdown': {},
                'rule_breakdown': {},
                'mitre_breakdown': {}
            }
        
        # Count matches by severity
        severity_breakdown = {}
        for match in matches:
            severity = match.get('severity', 'unknown')
            severity_breakdown[severity] = severity_breakdown.get(severity, 0) + 1
        
        # Count matches by rule
        rule_breakdown = {}
        for match in matches:
            rule_title = match.get('sigma_rule_title', 'unknown')
            rule_breakdown[rule_title] = rule_breakdown.get(rule_title, 0) + 1
        
        # Count MITRE techniques
        mitre_breakdown = {}
        for match in matches:
            techniques = match.get('mitre_techniques', [])
            for technique in techniques:
                mitre_breakdown[technique] = mitre_breakdown.get(technique, 0) + 1
        
        return {
            'total_matches': len(matches),
            'severity_breakdown': severity_breakdown,
            'rule_breakdown': rule_breakdown,
            'mitre_breakdown': mitre_breakdown,
            'top_rules': sorted(rule_breakdown.items(), key=lambda x: x[1], reverse=True)[:10],
            'top_techniques': sorted(mitre_breakdown.items(), key=lambda x: x[1], reverse=True)[:10]
        }

def create_sample_sigma_rules():
    """Create sample Sigma rules file."""
    sample_rules = {
        'title': 'TraceBack Sample Sigma Rules',
        'description': 'Sample Sigma rules for TraceBack testing',
        'rules': [
            {
                'title': 'Multiple Failed Logins',
                'id': 'traceback_001',
                'description': 'Detects multiple failed login attempts indicating brute force',
                'level': 'high',
                'detection': {
                    'condition': 'selection',
                    'selection': {
                        'event_type': 'login_failed'
                    }
                },
                'mitre': ['T1110']
            },
            {
                'title': 'Suspicious PowerShell Activity',
                'id': 'traceback_002',
                'description': 'Detects suspicious PowerShell commands',
                'level': 'critical',
                'detection': {
                    'condition': 'selection',
                    'selection': {
                        'event_type': 'shell_command',
                        'description': '*powershell* -enc*'
                    }
                },
                'mitre': ['T1059.001']
            }
        ]
    }
    
    sigma_dir = os.path.join(os.path.dirname(__file__), '..', 'sigma_rules')
    os.makedirs(sigma_dir, exist_ok=True)
    
    rules_file = os.path.join(sigma_dir, 'sample_rules.yml')
    with open(rules_file, 'w') as f:
        yaml.dump(sample_rules, f, default_flow_style=False)
    
    return rules_file
