import os
import json
import uuid
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from dataclasses import dataclass, asdict
from enum import Enum
import pandas as pd

class CaseStatus(Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    UNDER_REVIEW = "under_review"
    CLOSED = "closed"
    ARCHIVED = "archived"

class CasePriority(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class EvidenceType(Enum):
    FILE = "file"
    MEMORY_DUMP = "memory_dump"
    DISK_IMAGE = "disk_image"
    LOG_FILE = "log_file"
    REGISTRY_HIVE = "registry_hive"
    NETWORK_CAPTURE = "network_capture"
    SCREENSHOT = "screenshot"
    OTHER = "other"

@dataclass
class Evidence:
    evidence_id: str
    case_id: str
    evidence_type: EvidenceType
    file_path: str
    file_hash: str
    file_size: int
    collected_at: datetime
    collected_by: str
    description: str
    chain_of_custody: List[Dict]
    metadata: Dict

@dataclass
class CaseNote:
    note_id: str
    case_id: str
    author: str
    content: str
    timestamp: datetime
    note_type: str  # investigation, finding, recommendation, etc.

@dataclass
class Case:
    case_id: str
    title: str
    description: str
    status: CaseStatus
    priority: CasePriority
    created_at: datetime
    updated_at: datetime
    created_by: str
    assigned_to: str
    evidence: List[Evidence]
    notes: List[CaseNote]
    tags: List[str]
    metadata: Dict

class CaseManager:
    """Comprehensive case management system for TraceBack."""
    
    def __init__(self, storage_path: str = "data/cases"):
        self.storage_path = storage_path
        self.cases_file = os.path.join(storage_path, "cases.json")
        self.evidence_file = os.path.join(storage_path, "evidence.json")
        self.notes_file = os.path.join(storage_path, "notes.json")
        
        # Ensure storage directory exists
        os.makedirs(storage_path, exist_ok=True)
        
        # Load existing data
        self.cases = self._load_cases()
        self.evidence = self._load_evidence()
        self.notes = self._load_notes()
    
    def create_case(self, title: str, description: str, priority: CasePriority = CasePriority.MEDIUM,
                   created_by: str = "system", assigned_to: str = "unassigned",
                   tags: List[str] = None) -> str:
        """Create a new investigation case."""
        case_id = f"CASE_{datetime.now().strftime('%Y%m%d')}_{str(uuid.uuid4())[:8].upper()}"
        
        new_case = Case(
            case_id=case_id,
            title=title,
            description=description,
            status=CaseStatus.OPEN,
            priority=priority,
            created_at=datetime.now(),
            updated_at=datetime.now(),
            created_by=created_by,
            assigned_to=assigned_to,
            evidence=[],
            notes=[],
            tags=tags or [],
            metadata={}
        )
        
        self.cases[case_id] = new_case
        self._save_cases()
        
        return case_id
    
    def update_case(self, case_id: str, **kwargs) -> bool:
        """Update case details."""
        if case_id not in self.cases:
            return False
        
        case = self.cases[case_id]
        
        # Update allowed fields
        updatable_fields = ['title', 'description', 'status', 'priority', 'assigned_to', 'tags']
        for field, value in kwargs.items():
            if field in updatable_fields and hasattr(case, field):
                setattr(case, field, value)
        
        case.updated_at = datetime.now()
        self._save_cases()
        
        return True
    
    def add_evidence(self, case_id: str, evidence_type: EvidenceType, file_path: str,
                    file_hash: str, file_size: int, collected_by: str,
                    description: str, metadata: Dict = None) -> str:
        """Add evidence to a case."""
        if case_id not in self.cases:
            return None
        
        evidence_id = f"EVID_{str(uuid.uuid4())[:8].upper()}"
        
        # Calculate file hash if not provided
        if not file_hash and os.path.exists(file_path):
            file_hash = self._calculate_file_hash(file_path)
        
        # Get file size if not provided
        if file_size == 0 and os.path.exists(file_path):
            file_size = os.path.getsize(file_path)
        
        new_evidence = Evidence(
            evidence_id=evidence_id,
            case_id=case_id,
            evidence_type=evidence_type,
            file_path=file_path,
            file_hash=file_hash,
            file_size=file_size,
            collected_at=datetime.now(),
            collected_by=collected_by,
            description=description,
            chain_of_custody=[{
                'action': 'collected',
                'timestamp': datetime.now().isoformat(),
                'user': collected_by,
                'location': file_path
            }],
            metadata=metadata or {}
        )
        
        self.evidence[evidence_id] = new_evidence
        self.cases[case_id].evidence.append(new_evidence)
        
        # Update case timestamp
        self.cases[case_id].updated_at = datetime.now()
        
        self._save_evidence()
        self._save_cases()
        
        return evidence_id
    
    def add_note(self, case_id: str, author: str, content: str, note_type: str = "investigation") -> str:
        """Add a note to a case."""
        if case_id not in self.cases:
            return None
        
        note_id = f"NOTE_{str(uuid.uuid4())[:8].upper()}"
        
        new_note = CaseNote(
            note_id=note_id,
            case_id=case_id,
            author=author,
            content=content,
            timestamp=datetime.now(),
            note_type=note_type
        )
        
        self.notes[note_id] = new_note
        self.cases[case_id].notes.append(new_note)
        
        # Update case timestamp
        self.cases[case_id].updated_at = datetime.now()
        
        self._save_notes()
        self._save_cases()
        
        return note_id
    
    def get_case(self, case_id: str) -> Optional[Dict]:
        """Get case details."""
        if case_id not in self.cases:
            return None
        
        case = self.cases[case_id]
        
        return {
            'case_id': case.case_id,
            'title': case.title,
            'description': case.description,
            'status': case.status.value,
            'priority': case.priority.value,
            'created_at': case.created_at.isoformat(),
            'updated_at': case.updated_at.isoformat(),
            'created_by': case.created_by,
            'assigned_to': case.assigned_to,
            'evidence_count': len(case.evidence),
            'notes_count': len(case.notes),
            'tags': case.tags,
            'metadata': case.metadata
        }
    
    def get_case_details(self, case_id: str) -> Optional[Dict]:
        """Get detailed case information including evidence and notes."""
        if case_id not in self.cases:
            return None
        
        case = self.cases[case_id]
        
        # Convert evidence to dict format
        evidence_list = []
        for evidence in case.evidence:
            evidence_dict = asdict(evidence)
            evidence_dict['evidence_type'] = evidence.evidence_type.value
            evidence_dict['collected_at'] = evidence.collected_at.isoformat()
            evidence_dict['chain_of_custody'] = evidence.chain_of_custody
            evidence_list.append(evidence_dict)
        
        # Convert notes to dict format
        notes_list = []
        for note in case.notes:
            note_dict = asdict(note)
            note_dict['timestamp'] = note.timestamp.isoformat()
            notes_list.append(note_dict)
        
        return {
            'case_id': case.case_id,
            'title': case.title,
            'description': case.description,
            'status': case.status.value,
            'priority': case.priority.value,
            'created_at': case.created_at.isoformat(),
            'updated_at': case.updated_at.isoformat(),
            'created_by': case.created_by,
            'assigned_to': case.assigned_to,
            'evidence': evidence_list,
            'notes': notes_list,
            'tags': case.tags,
            'metadata': case.metadata
        }
    
    def list_cases(self, status: Optional[CaseStatus] = None, 
                   priority: Optional[CasePriority] = None,
                   assigned_to: Optional[str] = None,
                   limit: int = 100) -> List[Dict]:
        """List cases with optional filtering."""
        cases_list = []
        
        for case in self.cases.values():
            # Apply filters
            if status and case.status != status:
                continue
            if priority and case.priority != priority:
                continue
            if assigned_to and case.assigned_to != assigned_to:
                continue
            
            cases_list.append({
                'case_id': case.case_id,
                'title': case.title,
                'status': case.status.value,
                'priority': case.priority.value,
                'created_at': case.created_at.isoformat(),
                'updated_at': case.updated_at.isoformat(),
                'assigned_to': case.assigned_to,
                'evidence_count': len(case.evidence),
                'notes_count': len(case.notes),
                'tags': case.tags
            })
        
        # Sort by updated_at (most recent first)
        cases_list.sort(key=lambda x: x['updated_at'], reverse=True)
        
        return cases_list[:limit]
    
    def search_cases(self, query: str) -> List[Dict]:
        """Search cases by title, description, or tags."""
        results = []
        query_lower = query.lower()
        
        for case in self.cases.values():
            if (query_lower in case.title.lower() or 
                query_lower in case.description.lower() or
                any(query_lower in tag.lower() for tag in case.tags)):
                
                results.append({
                    'case_id': case.case_id,
                    'title': case.title,
                    'status': case.status.value,
                    'priority': case.priority.value,
                    'created_at': case.created_at.isoformat(),
                    'updated_at': case.updated_at.isoformat(),
                    'assigned_to': case.assigned_to,
                    'evidence_count': len(case.evidence),
                    'notes_count': len(case.notes),
                    'tags': case.tags
                })
        
        return results
    
    def update_evidence_custody(self, evidence_id: str, action: str, user: str, 
                               location: str = None, notes: str = None) -> bool:
        """Update evidence chain of custody."""
        if evidence_id not in self.evidence:
            return False
        
        evidence = self.evidence[evidence_id]
        
        custody_entry = {
            'action': action,
            'timestamp': datetime.now().isoformat(),
            'user': user,
            'location': location or evidence.file_path
        }
        
        if notes:
            custody_entry['notes'] = notes
        
        evidence.chain_of_custody.append(custody_entry)
        self._save_evidence()
        
        return True
    
    def get_case_statistics(self) -> Dict:
        """Get case management statistics."""
        total_cases = len(self.cases)
        
        status_counts = {}
        priority_counts = {}
        
        for case in self.cases.values():
            status = case.status.value
            priority = case.priority.value
            
            status_counts[status] = status_counts.get(status, 0) + 1
            priority_counts[priority] = priority_counts.get(priority, 0) + 1
        
        # Calculate cases by age
        now = datetime.now()
        age_ranges = {
            '0-7_days': 0,
            '8-30_days': 0,
            '31-90_days': 0,
            '90+_days': 0
        }
        
        for case in self.cases.values():
            age = now - case.created_at
            if age.days <= 7:
                age_ranges['0-7_days'] += 1
            elif age.days <= 30:
                age_ranges['8-30_days'] += 1
            elif age.days <= 90:
                age_ranges['31-90_days'] += 1
            else:
                age_ranges['90+_days'] += 1
        
        return {
            'total_cases': total_cases,
            'status_breakdown': status_counts,
            'priority_breakdown': priority_counts,
            'age_distribution': age_ranges,
            'total_evidence': len(self.evidence),
            'total_notes': len(self.notes)
        }
    
    def archive_case(self, case_id: str) -> bool:
        """Archive a case."""
        if case_id not in self.cases:
            return False
        
        return self.update_case(case_id, status=CaseStatus.ARCHIVED)
    
    def close_case(self, case_id: str, closing_notes: str = None) -> bool:
        """Close a case."""
        if case_id not in self.cases:
            return False
        
        # Add closing note if provided
        if closing_notes:
            self.add_note(case_id, "system", closing_notes, "case_closure")
        
        return self.update_case(case_id, status=CaseStatus.CLOSED)
    
    def _calculate_file_hash(self, file_path: str) -> str:
        """Calculate SHA-256 hash of a file."""
        import hashlib
        
        hash_sha256 = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_sha256.update(chunk)
            return hash_sha256.hexdigest()
        except:
            return ""
    
    def _load_cases(self) -> Dict[str, Case]:
        """Load cases from storage."""
        try:
            if os.path.exists(self.cases_file):
                with open(self.cases_file, 'r') as f:
                    data = json.load(f)
                    cases = {}
                    for case_id, case_dict in data.items():
                        case = Case(
                            case_id=case_dict['case_id'],
                            title=case_dict['title'],
                            description=case_dict['description'],
                            status=CaseStatus(case_dict['status']),
                            priority=CasePriority(case_dict['priority']),
                            created_at=datetime.fromisoformat(case_dict['created_at']),
                            updated_at=datetime.fromisoformat(case_dict['updated_at']),
                            created_by=case_dict['created_by'],
                            assigned_to=case_dict['assigned_to'],
                            evidence=[],  # Will be loaded separately
                            notes=[],  # Will be loaded separately
                            tags=case_dict.get('tags', []),
                            metadata=case_dict.get('metadata', {})
                        )
                        cases[case_id] = case
                    return cases
        except Exception as e:
            print(f"Error loading cases: {e}")
        
        return {}
    
    def _load_evidence(self) -> Dict[str, Evidence]:
        """Load evidence from storage."""
        try:
            if os.path.exists(self.evidence_file):
                with open(self.evidence_file, 'r') as f:
                    data = json.load(f)
                    evidence = {}
                    for evidence_id, evidence_dict in data.items():
                        evidence_obj = Evidence(
                            evidence_id=evidence_dict['evidence_id'],
                            case_id=evidence_dict['case_id'],
                            evidence_type=EvidenceType(evidence_dict['evidence_type']),
                            file_path=evidence_dict['file_path'],
                            file_hash=evidence_dict['file_hash'],
                            file_size=evidence_dict['file_size'],
                            collected_at=datetime.fromisoformat(evidence_dict['collected_at']),
                            collected_by=evidence_dict['collected_by'],
                            description=evidence_dict['description'],
                            chain_of_custody=evidence_dict.get('chain_of_custody', []),
                            metadata=evidence_dict.get('metadata', {})
                        )
                        evidence[evidence_id] = evidence_obj
                        
                        # Link evidence to case
                        if evidence_obj.case_id in self.cases:
                            self.cases[evidence_obj.case_id].evidence.append(evidence_obj)
                    
                    return evidence
        except Exception as e:
            print(f"Error loading evidence: {e}")
        
        return {}
    
    def _load_notes(self) -> Dict[str, CaseNote]:
        """Load notes from storage."""
        try:
            if os.path.exists(self.notes_file):
                with open(self.notes_file, 'r') as f:
                    data = json.load(f)
                    notes = {}
                    for note_id, note_dict in data.items():
                        note = CaseNote(
                            note_id=note_dict['note_id'],
                            case_id=note_dict['case_id'],
                            author=note_dict['author'],
                            content=note_dict['content'],
                            timestamp=datetime.fromisoformat(note_dict['timestamp']),
                            note_type=note_dict.get('note_type', 'investigation')
                        )
                        notes[note_id] = note
                        
                        # Link note to case
                        if note.case_id in self.cases:
                            self.cases[note.case_id].notes.append(note)
                    
                    return notes
        except Exception as e:
            print(f"Error loading notes: {e}")
        
        return {}
    
    def _save_cases(self):
        """Save cases to storage."""
        try:
            cases_data = {}
            for case_id, case in self.cases.items():
                cases_data[case_id] = {
                    'case_id': case.case_id,
                    'title': case.title,
                    'description': case.description,
                    'status': case.status.value,
                    'priority': case.priority.value,
                    'created_at': case.created_at.isoformat(),
                    'updated_at': case.updated_at.isoformat(),
                    'created_by': case.created_by,
                    'assigned_to': case.assigned_to,
                    'tags': case.tags,
                    'metadata': case.metadata
                }
            
            with open(self.cases_file, 'w') as f:
                json.dump(cases_data, f, indent=2)
        except Exception as e:
            print(f"Error saving cases: {e}")
    
    def _save_evidence(self):
        """Save evidence to storage."""
        try:
            evidence_data = {}
            for evidence_id, evidence in self.evidence.items():
                evidence_data[evidence_id] = {
                    'evidence_id': evidence.evidence_id,
                    'case_id': evidence.case_id,
                    'evidence_type': evidence.evidence_type.value,
                    'file_path': evidence.file_path,
                    'file_hash': evidence.file_hash,
                    'file_size': evidence.file_size,
                    'collected_at': evidence.collected_at.isoformat(),
                    'collected_by': evidence.collected_by,
                    'description': evidence.description,
                    'chain_of_custody': evidence.chain_of_custody,
                    'metadata': evidence.metadata
                }
            
            with open(self.evidence_file, 'w') as f:
                json.dump(evidence_data, f, indent=2)
        except Exception as e:
            print(f"Error saving evidence: {e}")
    
    def _save_notes(self):
        """Save notes to storage."""
        try:
            notes_data = {}
            for note_id, note in self.notes.items():
                notes_data[note_id] = {
                    'note_id': note.note_id,
                    'case_id': note.case_id,
                    'author': note.author,
                    'content': note.content,
                    'timestamp': note.timestamp.isoformat(),
                    'note_type': note.note_type
                }
            
            with open(self.notes_file, 'w') as f:
                json.dump(notes_data, f, indent=2)
        except Exception as e:
            print(f"Error saving notes: {e}")

# Global case manager instance
_global_case_manager = None

def get_case_manager() -> CaseManager:
    """Get the global case manager instance."""
    global _global_case_manager
    if _global_case_manager is None:
        _global_case_manager = CaseManager()
    return _global_case_manager
