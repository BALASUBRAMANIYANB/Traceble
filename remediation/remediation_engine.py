import os
import json
import subprocess
from datetime import datetime
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
import platform

class RemediationAction(Enum):
    BLOCK_IP = "block_ip"
    KILL_PROCESS = "kill_process"
    QUARANTINE_FILE = "quarantine_file"
    DISABLE_ACCOUNT = "disable_account"
    ISOLATE_SYSTEM = "isolate_system"
    UPDATE_FIREWALL = "update_firewall"
    PATCH_VULNERABILITY = "patch_vulnerability"
    RESET_PASSWORDS = "reset_passwords"
    CLEAR_PERSISTENCE = "clear_persistence"
    COLLECT_EVIDENCE = "collect_evidence"

class RemediationPriority(Enum):
    IMMEDIATE = "immediate"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

class RemediationStatus(Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"

@dataclass
class RemediationStep:
    step_id: str
    action: RemediationAction
    description: str
    command: str
    priority: RemediationPriority
    estimated_time: int  # in seconds
    risk_level: str  # low, medium, high
    prerequisites: List[str]
    rollback_command: Optional[str]
    status: RemediationStatus
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    result: Optional[Dict]
    error_message: Optional[str]

@dataclass
class RemediationPlan:
    plan_id: str
    incident_id: str
    threat_type: str
    severity: str
    created_at: datetime
    created_by: str
    steps: List[RemediationStep]
    status: RemediationStatus
    total_estimated_time: int
    overall_risk: str

class RemediationEngine:
    """Automated remediation recommendation and execution engine."""
    
    def __init__(self, config_path: str = "config/remediation_config.json"):
        self.config_path = config_path
        self.plans = {}
        self.config = self._load_config()
        
        # Load remediation knowledge base
        self.knowledge_base = self._load_knowledge_base()
        
        # Ensure config directory exists
        os.makedirs(os.path.dirname(config_path), exist_ok=True)
    
    def _load_config(self) -> Dict:
        """Load remediation configuration."""
        default_config = {
            "auto_execute": False,  # Don't auto-execute by default
            "require_approval": True,
            "backup_before_action": True,
            "max_concurrent_steps": 3,
            "timeout_seconds": 300,
            "allowed_actions": [
                "collect_evidence",
                "block_ip",
                "quarantine_file"
            ],
            "blocked_actions": [
                "isolate_system",
                "disable_account"
            ]
        }
        
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, 'r') as f:
                    config = json.load(f)
                    # Merge with defaults
                    return {**default_config, **config}
        except Exception as e:
            print(f"Error loading remediation config: {e}")
        
        return default_config
    
    def _load_knowledge_base(self) -> Dict:
        """Load remediation knowledge base."""
        return {
            "brute_force_attack": {
                "actions": [
                    {
                        "action": RemediationAction.BLOCK_IP,
                        "description": "Block attacker IP addresses",
                        "priority": RemediationPriority.IMMEDIATE,
                        "risk_level": "low"
                    },
                    {
                        "action": RemediationAction.RESET_PASSWORDS,
                        "description": "Reset passwords for targeted accounts",
                        "priority": RemediationPriority.HIGH,
                        "risk_level": "medium"
                    },
                    {
                        "action": RemediationAction.UPDATE_FIREWALL,
                        "description": "Update firewall rules to prevent further attacks",
                        "priority": RemediationPriority.HIGH,
                        "risk_level": "low"
                    }
                ]
            },
            "malware_infection": {
                "actions": [
                    {
                        "action": RemediationAction.QUARANTINE_FILE,
                        "description": "Quarantine malicious files",
                        "priority": RemediationPriority.IMMEDIATE,
                        "risk_level": "medium"
                    },
                    {
                        "action": RemediationAction.KILL_PROCESS,
                        "description": "Terminate malicious processes",
                        "priority": RemediationPriority.IMMEDIATE,
                        "risk_level": "high"
                    },
                    {
                        "action": RemediationAction.CLEAR_PERSISTENCE,
                        "description": "Remove persistence mechanisms",
                        "priority": RemediationPriority.HIGH,
                        "risk_level": "high"
                    },
                    {
                        "action": RemediationAction.PATCH_VULNERABILITY,
                        "description": "Patch vulnerabilities used by malware",
                        "priority": RemediationPriority.MEDIUM,
                        "risk_level": "low"
                    }
                ]
            },
            "privilege_escalation": {
                "actions": [
                    {
                        "action": RemediationAction.DISABLE_ACCOUNT,
                        "description": "Disable compromised accounts",
                        "priority": RemediationPriority.IMMEDIATE,
                        "risk_level": "high"
                    },
                    {
                        "action": RemediationAction.CLEAR_PERSISTENCE,
                        "description": "Remove persistence mechanisms",
                        "priority": RemediationPriority.HIGH,
                        "risk_level": "high"
                    },
                    {
                        "action": RemediationAction.RESET_PASSWORDS,
                        "description": "Reset passwords for privileged accounts",
                        "priority": RemediationPriority.IMMEDIATE,
                        "risk_level": "medium"
                    }
                ]
            },
            "data_exfiltration": {
                "actions": [
                    {
                        "action": RemediationAction.ISOLATE_SYSTEM,
                        "description": "Isolate affected systems from network",
                        "priority": RemediationPriority.IMMEDIATE,
                        "risk_level": "high"
                    },
                    {
                        "action": RemediationAction.BLOCK_IP,
                        "description": "Block external IP addresses involved in exfiltration",
                        "priority": RemediationPriority.IMMEDIATE,
                        "risk_level": "low"
                    },
                    {
                        "action": RemediationAction.COLLECT_EVIDENCE,
                        "description": "Collect evidence for investigation",
                        "priority": RemediationPriority.HIGH,
                        "risk_level": "low"
                    }
                ]
            },
            "lateral_movement": {
                "actions": [
                    {
                        "action": RemediationAction.ISOLATE_SYSTEM,
                        "description": "Isolate compromised systems",
                        "priority": RemediationPriority.HIGH,
                        "risk_level": "high"
                    },
                    {
                        "action": RemediationAction.DISABLE_ACCOUNT,
                        "description": "Disable accounts used for lateral movement",
                        "priority": RemediationPriority.IMMEDIATE,
                        "risk_level": "high"
                    },
                    {
                        "action": RemediationAction.UPDATE_FIREWALL,
                        "description": "Update network segmentation rules",
                        "priority": RemediationPriority.HIGH,
                        "risk_level": "medium"
                    }
                ]
            },
            "persistence_mechanism": {
                "actions": [
                    {
                        "action": RemediationAction.CLEAR_PERSISTENCE,
                        "description": "Remove persistence mechanisms",
                        "priority": RemediationPriority.HIGH,
                        "risk_level": "high"
                    },
                    {
                        "action": RemediationAction.QUARANTINE_FILE,
                        "description": "Quarantine files used for persistence",
                        "priority": RemediationPriority.MEDIUM,
                        "risk_level": "medium"
                    }
                ]
            }
        }
    
    def generate_remediation_plan(self, incident_id: str, threat_type: str, 
                                 severity: str, events: List[Dict], 
                                 created_by: str = "system") -> str:
        """Generate a remediation plan for an incident."""
        plan_id = f"PLAN_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{str(uuid.uuid4())[:8].upper()}"
        
        # Get base actions from knowledge base
        base_actions = self.knowledge_base.get(threat_type, {}).get("actions", [])
        
        # Customize actions based on events and severity
        steps = []
        total_time = 0
        
        for i, action_config in enumerate(base_actions):
            step_id = f"STEP_{i+1:03d}"
            
            # Generate specific command based on action and events
            command = self._generate_command(action_config["action"], events)
            
            # Adjust priority based on severity
            priority = self._adjust_priority(action_config["priority"], severity)
            
            # Estimate time based on action type
            estimated_time = self._estimate_time(action_config["action"])
            
            # Generate rollback command
            rollback_command = self._generate_rollback_command(action_config["action"], events)
            
            step = RemediationStep(
                step_id=step_id,
                action=action_config["action"],
                description=action_config["description"],
                command=command,
                priority=priority,
                estimated_time=estimated_time,
                risk_level=action_config["risk_level"],
                prerequisites=[],
                rollback_command=rollback_command,
                status=RemediationStatus.PENDING,
                started_at=None,
                completed_at=None,
                result=None,
                error_message=None
            )
            
            steps.append(step)
            total_time += estimated_time
        
        # Calculate overall risk
        overall_risk = self._calculate_overall_risk(steps)
        
        plan = RemediationPlan(
            plan_id=plan_id,
            incident_id=incident_id,
            threat_type=threat_type,
            severity=severity,
            created_at=datetime.now(),
            created_by=created_by,
            steps=steps,
            status=RemediationStatus.PENDING,
            total_estimated_time=total_time,
            overall_risk=overall_risk
        )
        
        self.plans[plan_id] = plan
        self._save_plans()
        
        return plan_id
    
    def _generate_command(self, action: RemediationAction, events: List[Dict]) -> str:
        """Generate specific command for an action based on events."""
        system = platform.system().lower()
        
        if action == RemediationAction.BLOCK_IP:
            # Extract IP addresses from events
            ips = set()
            for event in events:
                if 'ip_address' in event:
                    ips.add(event['ip_address'])
                elif 'foreign_ip' in event.get('raw', {}):
                    ips.add(event['raw']['foreign_ip'])
            
            if ips:
                ip_list = ', '.join(ips)
                if system == 'windows':
                    return f'netsh advfirewall firewall add rule name="Block_IP_{datetime.now().strftime("%Y%m%d%H%M%S")}" dir=in action=block remoteip={ip_list}'
                else:
                    return f'iptables -A INPUT -s {ip_list.replace(", ", " -j DROP && iptables -A INPUT -s ")} -j DROP'
        
        elif action == RemediationAction.KILL_PROCESS:
            # Extract process names from events
            processes = set()
            for event in events:
                if 'process_name' in event:
                    processes.add(event['process_name'])
                elif 'executable' in event:
                    processes.add(event['executable'])
            
            if processes:
                if system == 'windows':
                    return f'taskkill /F /IM {" /IM ".join(processes)}'
                else:
                    return f'pkill -f {" -f ".join(processes)}'
        
        elif action == RemediationAction.QUARANTINE_FILE:
            # Extract file paths from events
            files = set()
            for event in events:
                if 'file_path' in event:
                    files.add(event['file_path'])
                elif 'artifact' in event:
                    files.add(event['artifact'])
            
            if files:
                quarantine_dir = f"data/quarantine/{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                if system == 'windows':
                    return f'mkdir "{quarantine_dir}" & move {" ".join(f\'"{f}"\' for f in files)} "{quarantine_dir}"'
                else:
                    return f'mkdir -p "{quarantine_dir}" && mv {" ".join(files)} "{quarantine_dir}"'
        
        elif action == RemediationAction.DISABLE_ACCOUNT:
            # Extract usernames from events
            users = set()
            for event in events:
                if 'username' in event:
                    users.add(event['username'])
                elif 'user' in event.get('description', '').lower():
                    # Extract username from description
                    desc = event['description']
                    if 'user' in desc.lower():
                        words = desc.split()
                        for i, word in enumerate(words):
                            if word.lower() == 'user' and i + 1 < len(words):
                                users.add(words[i + 1])
            
            if users:
                if system == 'windows':
                    return f'net user {" ".join(users)} /active:no'
                else:
                    return f'usermod -L {" ".join(users)}'
        
        elif action == RemediationAction.UPDATE_FIREWALL:
            if system == 'windows':
                return 'netsh advfirewall firewall add rule name="Block_Suspicious" dir=in action=block protocol=TCP remoteport=4444,5555,6666'
            else:
                return 'iptables -A INPUT -p tcp --dport 4444:6666 -j DROP'
        
        elif action == RemediationAction.CLEAR_PERSISTENCE:
            if system == 'windows':
                return 'reg delete "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" /v suspicious_entry /f'
            else:
                return 'crontab -r && systemctl disable suspicious_service'
        
        elif action == RemediationAction.RESET_PASSWORDS:
            # Generate password reset commands
            return 'echo "Password reset required - manual intervention needed"'
        
        elif action == RemediationAction.COLLECT_EVIDENCE:
            evidence_dir = f"data/evidence/{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            return f'mkdir -p "{evidence_dir}" && cp -r /var/log/* "{evidence_dir}/"'
        
        # Default command
        return f'# Remediation action: {action.value}'
    
    def _generate_rollback_command(self, action: RemediationAction, events: List[Dict]) -> Optional[str]:
        """Generate rollback command for an action."""
        system = platform.system().lower()
        
        if action == RemediationAction.BLOCK_IP:
            return '# Rollback: Remove firewall rules'
        
        elif action == RemediationAction.KILL_PROCESS:
            return '# Rollback: Process termination cannot be rolled back'
        
        elif action == RemediationAction.QUARANTINE_FILE:
            return '# Rollback: Restore files from quarantine'
        
        elif action == RemediationAction.DISABLE_ACCOUNT:
            if system == 'windows':
                return '# Rollback: net user username /active:yes'
            else:
                return '# Rollback: usermod -U username'
        
        elif action == RemediationAction.UPDATE_FIREWALL:
            return '# Rollback: Remove firewall rules'
        
        return None
    
    def _adjust_priority(self, base_priority: RemediationPriority, severity: str) -> RemediationPriority:
        """Adjust priority based on incident severity."""
        if severity == 'critical':
            if base_priority == RemediationPriority.LOW:
                return RemediationPriority.MEDIUM
            elif base_priority == RemediationPriority.MEDIUM:
                return RemediationPriority.HIGH
        elif severity == 'high':
            if base_priority == RemediationPriority.LOW:
                return RemediationPriority.MEDIUM
        
        return base_priority
    
    def _estimate_time(self, action: RemediationAction) -> int:
        """Estimate execution time for an action in seconds."""
        time_estimates = {
            RemediationAction.BLOCK_IP: 30,
            RemediationAction.KILL_PROCESS: 60,
            RemediationAction.QUARANTINE_FILE: 120,
            RemediationAction.DISABLE_ACCOUNT: 45,
            RemediationAction.ISOLATE_SYSTEM: 300,
            RemediationAction.UPDATE_FIREWALL: 90,
            RemediationAction.PATCH_VULNERABILITY: 600,
            RemediationAction.RESET_PASSWORDS: 180,
            RemediationAction.CLEAR_PERSISTENCE: 150,
            RemediationAction.COLLECT_EVIDENCE: 240
        }
        
        return time_estimates.get(action, 60)
    
    def _calculate_overall_risk(self, steps: List[RemediationStep]) -> str:
        """Calculate overall risk level for a plan."""
        risk_scores = {'low': 1, 'medium': 2, 'high': 3}
        total_score = 0
        
        for step in steps:
            total_score += risk_scores.get(step.risk_level, 2)
        
        average_score = total_score / len(steps) if steps else 2
        
        if average_score <= 1.5:
            return 'low'
        elif average_score <= 2.5:
            return 'medium'
        else:
            return 'high'
    
    def execute_plan(self, plan_id: str, auto_execute: bool = False) -> Dict:
        """Execute a remediation plan."""
        if plan_id not in self.plans:
            return {'success': False, 'error': 'Plan not found'}
        
        plan = self.plans[plan_id]
        
        # Check if auto-execution is allowed
        if auto_execute and not self.config.get('auto_execute', False):
            return {'success': False, 'error': 'Auto-execution not enabled'}
        
        # Check for blocked actions
        blocked_actions = self.config.get('blocked_actions', [])
        for step in plan.steps:
            if step.action.value in blocked_actions:
                step.status = RemediationStatus.SKIPPED
                step.error_message = f"Action {step.action.value} is blocked by configuration"
        
        # Execute steps in priority order
        priority_order = {
            RemediationPriority.IMMEDIATE: 0,
            RemediationPriority.HIGH: 1,
            RemediationPriority.MEDIUM: 2,
            RemediationPriority.LOW: 3
        }
        
        sorted_steps = sorted(plan.steps, key=lambda s: priority_order.get(s.priority, 4))
        
        results = []
        
        for step in sorted_steps:
            if step.status in [RemediationStatus.COMPLETED, RemediationStatus.SKIPPED]:
                continue
            
            # Check if action is allowed
            allowed_actions = self.config.get('allowed_actions', [])
            if step.action.value not in allowed_actions:
                step.status = RemediationStatus.SKIPPED
                step.error_message = f"Action {step.action.value} not in allowed actions"
                continue
            
            # Execute step
            result = self._execute_step(step)
            results.append(result)
        
        # Update plan status
        completed_steps = sum(1 for step in plan.steps if step.status == RemediationStatus.COMPLETED)
        failed_steps = sum(1 for step in plan.steps if step.status == RemediationStatus.FAILED)
        
        if completed_steps == len(plan.steps):
            plan.status = RemediationStatus.COMPLETED
        elif failed_steps > 0:
            plan.status = RemediationStatus.FAILED
        else:
            plan.status = RemediationStatus.IN_PROGRESS
        
        self._save_plans()
        
        return {
            'success': True,
            'plan_id': plan_id,
            'completed_steps': completed_steps,
            'failed_steps': failed_steps,
            'total_steps': len(plan.steps),
            'results': results
        }
    
    def _execute_step(self, step: RemediationStep) -> Dict:
        """Execute a single remediation step."""
        step.status = RemediationStatus.IN_PROGRESS
        step.started_at = datetime.now()
        
        try:
            # Execute the command
            result = subprocess.run(
                step.command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=self.config.get('timeout_seconds', 300)
            )
            
            step.completed_at = datetime.now()
            step.result = {
                'return_code': result.returncode,
                'stdout': result.stdout,
                'stderr': result.stderr
            }
            
            if result.returncode == 0:
                step.status = RemediationStatus.COMPLETED
                return {
                    'step_id': step.step_id,
                    'success': True,
                    'command': step.command,
                    'execution_time': (step.completed_at - step.started_at).total_seconds()
                }
            else:
                step.status = RemediationStatus.FAILED
                step.error_message = f"Command failed with return code {result.returncode}"
                return {
                    'step_id': step.step_id,
                    'success': False,
                    'command': step.command,
                    'error': step.error_message,
                    'return_code': result.returncode
                }
        
        except subprocess.TimeoutExpired:
            step.status = RemediationStatus.FAILED
            step.error_message = "Command execution timed out"
            step.completed_at = datetime.now()
            
            return {
                'step_id': step.step_id,
                'success': False,
                'command': step.command,
                'error': step.error_message
            }
        
        except Exception as e:
            step.status = RemediationStatus.FAILED
            step.error_message = str(e)
            step.completed_at = datetime.now()
            
            return {
                'step_id': step.step_id,
                'success': False,
                'command': step.command,
                'error': step.error_message
            }
    
    def get_plan(self, plan_id: str) -> Optional[Dict]:
        """Get remediation plan details."""
        if plan_id not in self.plans:
            return None
        
        plan = self.plans[plan_id]
        
        steps_data = []
        for step in plan.steps:
            step_data = {
                'step_id': step.step_id,
                'action': step.action.value,
                'description': step.description,
                'command': step.command,
                'priority': step.priority.value,
                'estimated_time': step.estimated_time,
                'risk_level': step.risk_level,
                'status': step.status.value,
                'started_at': step.started_at.isoformat() if step.started_at else None,
                'completed_at': step.completed_at.isoformat() if step.completed_at else None,
                'error_message': step.error_message
            }
            steps_data.append(step_data)
        
        return {
            'plan_id': plan.plan_id,
            'incident_id': plan.incident_id,
            'threat_type': plan.threat_type,
            'severity': plan.severity,
            'created_at': plan.created_at.isoformat(),
            'created_by': plan.created_by,
            'status': plan.status.value,
            'total_estimated_time': plan.total_estimated_time,
            'overall_risk': plan.overall_risk,
            'steps': steps_data
        }
    
    def list_plans(self, status: Optional[RemediationStatus] = None) -> List[Dict]:
        """List remediation plans."""
        plans_list = []
        
        for plan in self.plans.values():
            if status and plan.status != status:
                continue
            
            plans_list.append({
                'plan_id': plan.plan_id,
                'incident_id': plan.incident_id,
                'threat_type': plan.threat_type,
                'severity': plan.severity,
                'status': plan.status.value,
                'created_at': plan.created_at.isoformat(),
                'total_steps': len(plan.steps),
                'completed_steps': sum(1 for step in plan.steps if step.status == RemediationStatus.COMPLETED),
                'overall_risk': plan.overall_risk
            })
        
        return sorted(plans_list, key=lambda x: x['created_at'], reverse=True)
    
    def _save_plans(self):
        """Save plans to storage."""
        try:
            plans_data = {}
            for plan_id, plan in self.plans.items():
                steps_data = []
                for step in plan.steps:
                    step_dict = {
                        'step_id': step.step_id,
                        'action': step.action.value,
                        'description': step.description,
                        'command': step.command,
                        'priority': step.priority.value,
                        'estimated_time': step.estimated_time,
                        'risk_level': step.risk_level,
                        'prerequisites': step.prerequisites,
                        'rollback_command': step.rollback_command,
                        'status': step.status.value,
                        'started_at': step.started_at.isoformat() if step.started_at else None,
                        'completed_at': step.completed_at.isoformat() if step.completed_at else None,
                        'result': step.result,
                        'error_message': step.error_message
                    }
                    steps_data.append(step_dict)
                
                plans_data[plan_id] = {
                    'plan_id': plan.plan_id,
                    'incident_id': plan.incident_id,
                    'threat_type': plan.threat_type,
                    'severity': plan.severity,
                    'created_at': plan.created_at.isoformat(),
                    'created_by': plan.created_by,
                    'steps': steps_data,
                    'status': plan.status.value,
                    'total_estimated_time': plan.total_estimated_time,
                    'overall_risk': plan.overall_risk
                }
            
            with open(self.config_path.replace('.json', '_plans.json'), 'w') as f:
                json.dump(plans_data, f, indent=2)
        except Exception as e:
            print(f"Error saving plans: {e}")
    
    def _load_plans(self):
        """Load plans from storage."""
        try:
            plans_file = self.config_path.replace('.json', '_plans.json')
            if os.path.exists(plans_file):
                with open(plans_file, 'r') as f:
                    plans_data = json.load(f)
                    
                    for plan_id, plan_dict in plans_data.items():
                        steps = []
                        for step_dict in plan_dict['steps']:
                            step = RemediationStep(
                                step_id=step_dict['step_id'],
                                action=RemediationAction(step_dict['action']),
                                description=step_dict['description'],
                                command=step_dict['command'],
                                priority=RemediationPriority(step_dict['priority']),
                                estimated_time=step_dict['estimated_time'],
                                risk_level=step_dict['risk_level'],
                                prerequisites=step_dict['prerequisites'],
                                rollback_command=step_dict['rollback_command'],
                                status=RemediationStatus(step_dict['status']),
                                started_at=datetime.fromisoformat(step_dict['started_at']) if step_dict['started_at'] else None,
                                completed_at=datetime.fromisoformat(step_dict['completed_at']) if step_dict['completed_at'] else None,
                                result=step_dict['result'],
                                error_message=step_dict['error_message']
                            )
                            steps.append(step)
                        
                        plan = RemediationPlan(
                            plan_id=plan_dict['plan_id'],
                            incident_id=plan_dict['incident_id'],
                            threat_type=plan_dict['threat_type'],
                            severity=plan_dict['severity'],
                            created_at=datetime.fromisoformat(plan_dict['created_at']),
                            created_by=plan_dict['created_by'],
                            steps=steps,
                            status=RemediationStatus(plan_dict['status']),
                            total_estimated_time=plan_dict['total_estimated_time'],
                            overall_risk=plan_dict['overall_risk']
                        )
                        
                        self.plans[plan_id] = plan
        except Exception as e:
            print(f"Error loading plans: {e}")

# Global remediation engine instance
_global_remediation_engine = None

def get_remediation_engine() -> RemediationEngine:
    """Get the global remediation engine instance."""
    global _global_remediation_engine
    if _global_remediation_engine is None:
        _global_remediation_engine = RemediationEngine()
        _global_remediation_engine._load_plans()
    return _global_remediation_engine
