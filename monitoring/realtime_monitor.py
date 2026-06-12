import asyncio
import time
import threading
from datetime import datetime, timedelta
from typing import List, Dict, Callable
import json
import os
from dataclasses import dataclass
from enum import Enum
import pandas as pd

class AlertSeverity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

@dataclass
class Alert:
    timestamp: datetime
    severity: AlertSeverity
    title: str
    description: str
    source: str
    event_data: Dict
    alert_id: str
    acknowledged: bool = False
    resolved: bool = False

class RealtimeMonitor:
    """Real-time monitoring and alerting system for TraceBack."""
    
    def __init__(self, alert_callback: Callable = None):
        self.alerts: List[Alert] = []
        self.alert_callback = alert_callback
        self.monitoring_rules = self._load_default_rules()
        self.is_monitoring = False
        self.monitor_thread = None
        self.alert_history_file = "data/alerts_history.json"
        self.max_alerts = 1000  # Maximum alerts to keep in memory
        
        # Load existing alert history
        self._load_alert_history()
    
    def _load_default_rules(self) -> List[Dict]:
        """Load default monitoring rules."""
        return [
            {
                'name': 'Brute Force Detection',
                'description': 'Detect multiple failed login attempts within short time',
                'condition': lambda events: self._detect_brute_force(events),
                'severity': AlertSeverity.HIGH,
                'time_window': 300,  # 5 minutes
                'threshold': 5
            },
            {
                'name': 'Privilege Escalation',
                'description': 'Detect suspicious privilege escalation activities',
                'condition': lambda events: self._detect_privilege_escalation(events),
                'severity': AlertSeverity.CRITICAL,
                'time_window': 600,  # 10 minutes
                'threshold': 1
            },
            {
                'name': 'Persistence Mechanism',
                'description': 'Detect creation of persistence mechanisms',
                'condition': lambda events: self._detect_persistence(events),
                'severity': AlertSeverity.MEDIUM,
                'time_window': 3600,  # 1 hour
                'threshold': 1
            },
            {
                'name': 'Data Exfiltration',
                'description': 'Detect potential data exfiltration activities',
                'condition': lambda events: self._detect_data_exfiltration(events),
                'severity': AlertSeverity.HIGH,
                'time_window': 1800,  # 30 minutes
                'threshold': 3
            },
            {
                'name': 'Lateral Movement',
                'description': 'Detect lateral movement activities',
                'condition': lambda events: self._detect_lateral_movement(events),
                'severity': AlertSeverity.HIGH,
                'time_window': 1800,  # 30 minutes
                'threshold': 2
            },
            {
                'name': 'Command and Control',
                'description': 'Detect C2 communication patterns',
                'condition': lambda events: self._detect_c2_communication(events),
                'severity': AlertSeverity.CRITICAL,
                'time_window': 600,  # 10 minutes
                'threshold': 1
            }
        ]
    
    def _detect_brute_force(self, events: List[Dict]) -> List[Dict]:
        """Detect brute force attacks."""
        recent_events = [e for e in events if 
                        e.get('event_type') == 'login_failed' and
                        self._is_recent(e, 300)]
        
        if len(recent_events) >= 5:
            return recent_events
        return []
    
    def _detect_privilege_escalation(self, events: List[Dict]) -> List[Dict]:
        """Detect privilege escalation attempts."""
        escalation_events = []
        for event in events:
            if not self._is_recent(event, 600):
                continue
                
            event_type = event.get('event_type', '')
            if event_type in ['admin_logon', 'added_to_admin_group', 'sudo_command']:
                escalation_events.append(event)
        
        return escalation_events
    
    def _detect_persistence(self, events: List[Dict]) -> List[Dict]:
        """Detect persistence mechanisms."""
        persistence_events = []
        for event in events:
            if not self._is_recent(event, 3600):
                continue
                
            event_type = event.get('event_type', '')
            if event_type in ['persistence', 'scheduled_task_created', 'new_service_installed']:
                persistence_events.append(event)
        
        return persistence_events
    
    def _detect_data_exfiltration(self, events: List[Dict]) -> List[Dict]:
        """Detect potential data exfiltration."""
        exfil_events = []
        for event in events:
            if not self._is_recent(event, 1800):
                continue
                
            description = event.get('description', '').lower()
            if any(keyword in description for keyword in 
                  ['upload', 'transfer', 'copy', 'move', 'download', 'ftp', 'sftp']):
                exfil_events.append(event)
        
        return exfil_events[:3]  # Return first 3 events
    
    def _detect_lateral_movement(self, events: List[Dict]) -> List[Dict]:
        """Detect lateral movement activities."""
        lateral_events = []
        for event in events:
            if not self._is_recent(event, 1800):
                continue
                
            event_type = event.get('event_type', '')
            if event_type in ['suspicious_connection', 'remote_access', 'network_in_memory']:
                lateral_events.append(event)
        
        return lateral_events[:2]  # Return first 2 events
    
    def _detect_c2_communication(self, events: List[Dict]) -> List[Dict]:
        """Detect command and control communication."""
        c2_events = []
        for event in events:
            if not self._is_recent(event, 600):
                continue
                
            description = event.get('description', '').lower()
            if any(keyword in description for keyword in 
                  ['c2', 'command', 'control', 'beacon', 'callback']):
                c2_events.append(event)
        
        return c2_events
    
    def _is_recent(self, event: Dict, seconds: int) -> bool:
        """Check if event is within the specified time window."""
        try:
            event_time = datetime.fromisoformat(event.get('timestamp', ''))
            return datetime.now() - event_time <= timedelta(seconds=seconds)
        except:
            return False
    
    def start_monitoring(self, event_source: Callable = None):
        """Start real-time monitoring."""
        if self.is_monitoring:
            return
        
        self.is_monitoring = True
        self.monitor_thread = threading.Thread(target=self._monitor_loop, args=(event_source,))
        self.monitor_thread.daemon = True
        self.monitor_thread.start()
    
    def stop_monitoring(self):
        """Stop real-time monitoring."""
        self.is_monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
    
    def _monitor_loop(self, event_source: Callable = None):
        """Main monitoring loop."""
        while self.is_monitoring:
            try:
                # Get recent events (from event source or mock data)
                if event_source:
                    events = event_source()
                else:
                    events = self._get_mock_events()
                
                # Process events against monitoring rules
                for rule in self.monitoring_rules:
                    try:
                        matching_events = rule['condition'](events)
                        if matching_events:
                            self._create_alert(rule, matching_events)
                    except Exception as e:
                        print(f"Error processing rule {rule['name']}: {e}")
                
                # Cleanup old alerts
                self._cleanup_old_alerts()
                
                # Sleep before next iteration
                time.sleep(30)  # Check every 30 seconds
                
            except Exception as e:
                print(f"Error in monitoring loop: {e}")
                time.sleep(60)  # Wait longer on error
    
    def _get_mock_events(self) -> List[Dict]:
        """Generate mock events for testing."""
        # This would be replaced with actual event collection
        return []
    
    def _create_alert(self, rule: Dict, events: List[Dict]):
        """Create an alert from rule matches."""
        alert_id = f"ALERT_{int(time.time())}_{len(self.alerts)}"
        
        alert = Alert(
            timestamp=datetime.now(),
            severity=rule['severity'],
            title=rule['name'],
            description=f"{rule['description']}. Triggered by {len(events)} events.",
            source="realtime_monitor",
            event_data={'rule': rule['name'], 'events': events},
            alert_id=alert_id
        )
        
        self.alerts.append(alert)
        
        # Call alert callback if provided
        if self.alert_callback:
            try:
                self.alert_callback(alert)
            except Exception as e:
                print(f"Error in alert callback: {e}")
        
        # Save alert to history
        self._save_alert_to_history(alert)
        
        # Maintain maximum alert count
        if len(self.alerts) > self.max_alerts:
            self.alerts = self.alerts[-self.max_alerts:]
    
    def _save_alert_to_history(self, alert: Alert):
        """Save alert to history file."""
        try:
            os.makedirs(os.path.dirname(self.alert_history_file), exist_ok=True)
            
            # Load existing history
            history = []
            if os.path.exists(self.alert_history_file):
                with open(self.alert_history_file, 'r') as f:
                    history = json.load(f)
            
            # Add new alert
            alert_dict = {
                'alert_id': alert.alert_id,
                'timestamp': alert.timestamp.isoformat(),
                'severity': alert.severity.value,
                'title': alert.title,
                'description': alert.description,
                'source': alert.source,
                'event_data': alert.event_data,
                'acknowledged': alert.acknowledged,
                'resolved': alert.resolved
            }
            history.append(alert_dict)
            
            # Keep only last 10000 alerts in history
            if len(history) > 10000:
                history = history[-10000:]
            
            # Save history
            with open(self.alert_history_file, 'w') as f:
                json.dump(history, f, indent=2)
                
        except Exception as e:
            print(f"Error saving alert to history: {e}")
    
    def _load_alert_history(self):
        """Load alert history from file."""
        try:
            if os.path.exists(self.alert_history_file):
                with open(self.alert_history_file, 'r') as f:
                    history = json.load(f)
                    # Convert history dicts to Alert objects (simplified)
                    self.alerts = []
                    for alert_dict in history[-100:]:  # Load last 100 alerts
                        alert = Alert(
                            timestamp=datetime.fromisoformat(alert_dict['timestamp']),
                            severity=AlertSeverity(alert_dict['severity']),
                            title=alert_dict['title'],
                            description=alert_dict['description'],
                            source=alert_dict['source'],
                            event_data=alert_dict['event_data'],
                            alert_id=alert_dict['alert_id'],
                            acknowledged=alert_dict.get('acknowledged', False),
                            resolved=alert_dict.get('resolved', False)
                        )
                        self.alerts.append(alert)
        except Exception as e:
            print(f"Error loading alert history: {e}")
    
    def _cleanup_old_alerts(self):
        """Remove old alerts from memory."""
        cutoff_time = datetime.now() - timedelta(hours=24)
        self.alerts = [alert for alert in self.alerts if alert.timestamp > cutoff_time]
    
    def get_active_alerts(self) -> List[Dict]:
        """Get all active (unresolved) alerts."""
        active_alerts = [alert for alert in self.alerts if not alert.resolved]
        return [
            {
                'alert_id': alert.alert_id,
                'timestamp': alert.timestamp.isoformat(),
                'severity': alert.severity.value,
                'title': alert.title,
                'description': alert.description,
                'acknowledged': alert.acknowledged,
                'event_count': len(alert.event_data.get('events', []))
            }
            for alert in active_alerts
        ]
    
    def acknowledge_alert(self, alert_id: str) -> bool:
        """Acknowledge an alert."""
        for alert in self.alerts:
            if alert.alert_id == alert_id:
                alert.acknowledged = True
                return True
        return False
    
    def resolve_alert(self, alert_id: str) -> bool:
        """Resolve an alert."""
        for alert in self.alerts:
            if alert.alert_id == alert_id:
                alert.resolved = True
                return True
        return False
    
    def get_alert_statistics(self) -> Dict:
        """Get alert statistics."""
        total_alerts = len(self.alerts)
        active_alerts = len([a for a in self.alerts if not a.resolved])
        acknowledged_alerts = len([a for a in self.alerts if a.acknowledged])
        
        severity_counts = {}
        for alert in self.alerts:
            severity = alert.severity.value
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        return {
            'total_alerts': total_alerts,
            'active_alerts': active_alerts,
            'acknowledged_alerts': acknowledged_alerts,
            'severity_breakdown': severity_counts,
            'monitoring_active': self.is_monitoring
        }

# Global monitor instance
_global_monitor = None

def get_monitor() -> RealtimeMonitor:
    """Get the global monitor instance."""
    global _global_monitor
    if _global_monitor is None:
        _global_monitor = RealtimeMonitor()
    return _global_monitor

def start_monitoring(event_source: Callable = None):
    """Start the global monitor."""
    monitor = get_monitor()
    monitor.start_monitoring(event_source)

def stop_monitoring():
    """Stop the global monitor."""
    monitor = get_monitor()
    monitor.stop_monitoring()
