import os
import json
import shutil
import sqlite3
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
import threading
import schedule
import time

class RetentionPeriod(Enum):
    IMMEDIATE = "immediate"
    ONE_DAY = "1_day"
    ONE_WEEK = "1_week"
    ONE_MONTH = "1_month"
    THREE_MONTHS = "3_months"
    SIX_MONTHS = "6_months"
    ONE_YEAR = "1_year"
    TWO_YEARS = "2_years"
    SEVEN_YEARS = "7_years"
    PERMANENT = "permanent"

class DataType(Enum):
    INVESTIGATIONS = "investigations"
    EVIDENCE = "evidence"
    REPORTS = "reports"
    LOGS = "logs"
    ALERTS = "alerts"
    TEMPORARY = "temporary"
    BACKUP = "backup"

class ArchiveStatus(Enum):
    ACTIVE = "active"
    ARCHIVED = "archived"
    DELETED = "deleted"
    COMPRESSED = "compressed"

@dataclass
class RetentionPolicy:
    data_type: DataType
    retention_period: RetentionPeriod
    archive_after: Optional[RetentionPeriod]
    compress_after: Optional[RetentionPeriod]
    delete_after: Optional[RetentionPeriod]
    exceptions: List[str]  # File patterns to exclude
    description: str

@dataclass
class ArchiveRecord:
    record_id: str
    data_type: DataType
    original_path: str
    archive_path: str
    archived_at: datetime
    file_size: int
    compressed_size: int
    retention_period: RetentionPeriod
    expires_at: datetime
    status: ArchiveStatus
    metadata: Dict

class RetentionManager:
    """Data retention and archival management system for TraceBack."""
    
    def __init__(self, config_path: str = "config/retention_config.json"):
        self.config_path = config_path
        self.config = self._load_config()
        self.policies = self._load_retention_policies()
        self.archive_records = {}
        self.scheduler_running = False
        
        # Ensure directories exist
        os.makedirs("data/active", exist_ok=True)
        os.makedirs("data/archive", exist_ok=True)
        os.makedirs("data/deleted", exist_ok=True)
        os.makedirs("config", exist_ok=True)
        
        # Load existing archive records
        self._load_archive_records()
        
        # Start scheduler
        self._start_scheduler()
    
    def _load_config(self) -> Dict:
        """Load retention configuration."""
        default_config = {
            "enabled": True,
            "schedule_interval_hours": 24,
            "compression_enabled": True,
            "archive_enabled": True,
            "backup_before_delete": True,
            "max_archive_size_gb": 100,
            "notification_enabled": True,
            "log_retention_days": 90,
            "database_retention_days": 365
        }
        
        try:
            if os.path.exists(self.config_path):
                with open(self.config_path, 'r') as f:
                    config = json.load(f)
                    return {**default_config, **config}
        except Exception as e:
            print(f"Error loading retention config: {e}")
        
        return default_config
    
    def _load_retention_policies(self) -> Dict[DataType, RetentionPolicy]:
        """Load retention policies."""
        policies = {
            DataType.INVESTIGATIONS: RetentionPolicy(
                data_type=DataType.INVESTIGATIONS,
                retention_period=RetentionPeriod.SEVEN_YEARS,
                archive_after=RetentionPeriod.ONE_YEAR,
                compress_after=RetentionPeriod.SIX_MONTHS,
                delete_after=RetentionPeriod.SEVEN_YEARS,
                exceptions=["critical_*", "legal_*"],
                description="Investigation cases and related data"
            ),
            DataType.EVIDENCE: RetentionPolicy(
                data_type=DataType.EVIDENCE,
                retention_period=RetentionPeriod.SEVEN_YEARS,
                archive_after=RetentionPeriod.SIX_MONTHS,
                compress_after=RetentionPeriod.THREE_MONTHS,
                delete_after=RetentionPeriod.SEVEN_YEARS,
                exceptions=["critical_*", "legal_*", "court_*"],
                description="Collected evidence files"
            ),
            DataType.REPORTS: RetentionPolicy(
                data_type=DataType.REPORTS,
                retention_period=RetentionPeriod.TWO_YEARS,
                archive_after=RetentionPeriod.SIX_MONTHS,
                compress_after=RetentionPeriod.ONE_MONTH,
                delete_after=RetentionPeriod.TWO_YEARS,
                exceptions=["executive_*", "legal_*"],
                description="Generated investigation reports"
            ),
            DataType.LOGS: RetentionPolicy(
                data_type=DataType.LOGS,
                retention_period=RetentionPeriod.ONE_YEAR,
                archive_after=RetentionPeriod.ONE_MONTH,
                compress_after=RetentionPeriod.ONE_WEEK,
                delete_after=RetentionPeriod.ONE_YEAR,
                exceptions=["error_*", "critical_*"],
                description="System and application logs"
            ),
            DataType.ALERTS: RetentionPolicy(
                data_type=DataType.ALERTS,
                retention_period=RetentionPeriod.SIX_MONTHS,
                archive_after=RetentionPeriod.ONE_MONTH,
                compress_after=RetentionPeriod.ONE_WEEK,
                delete_after=RetentionPeriod.SIX_MONTHS,
                exceptions=["critical_*", "high_*"],
                description="Security alerts and notifications"
            ),
            DataType.TEMPORARY: RetentionPolicy(
                data_type=DataType.TEMPORARY,
                retention_period=RetentionPeriod.ONE_DAY,
                archive_after=None,
                compress_after=None,
                delete_after=RetentionPeriod.ONE_DAY,
                exceptions=[],
                description="Temporary files and cache"
            ),
            DataType.BACKUP: RetentionPolicy(
                data_type=DataType.BACKUP,
                retention_period=RetentionPeriod.PERMANENT,
                archive_after=None,
                compress_after=RetentionPeriod.THREE_MONTHS,
                delete_after=None,
                exceptions=["critical_*", "full_*"],
                description="System and data backups"
            )
        }
        
        return policies
    
    def _start_scheduler(self):
        """Start the retention scheduler."""
        if not self.config.get('enabled', True):
            return
        
        def run_scheduler():
            while self.scheduler_running:
                try:
                    schedule.run_pending()
                    time.sleep(60)  # Check every minute
                except Exception as e:
                    print(f"Scheduler error: {e}")
        
        # Schedule daily retention check
        schedule.every().day.at("02:00").do(self.run_retention_check)
        
        self.scheduler_running = True
        scheduler_thread = threading.Thread(target=run_scheduler, daemon=True)
        scheduler_thread.start()
    
    def run_retention_check(self):
        """Run retention and archival check."""
        print("Starting retention check...")
        
        try:
            # Process each data type
            for data_type, policy in self.policies.items():
                self._process_data_type(data_type, policy)
            
            # Clean up archive records
            self._cleanup_archive_records()
            
            # Check archive size limits
            self._check_archive_size_limits()
            
            print("Retention check completed")
            
        except Exception as e:
            print(f"Retention check error: {e}")
    
    def _process_data_type(self, data_type: DataType, policy: RetentionPolicy):
        """Process retention for a specific data type."""
        data_path = f"data/active/{data_type.value}"
        
        if not os.path.exists(data_path):
            return
        
        current_time = datetime.now()
        
        # Walk through all files in data type directory
        for root, dirs, files in os.walk(data_path):
            for file in files:
                file_path = os.path.join(root, file)
                
                try:
                    # Get file modification time
                    file_time = datetime.fromtimestamp(os.path.getmtime(file_path))
                    file_age = current_time - file_time
                    
                    # Check if file should be excluded
                    if self._should_exclude_file(file, policy.exceptions):
                        continue
                    
                    # Check for archival
                    if policy.archive_after and self._should_archive(file_age, policy.archive_after):
                        self._archive_file(file_path, data_type, policy)
                    
                    # Check for compression
                    elif policy.compress_after and self._should_compress(file_age, policy.compress_after):
                        self._compress_file(file_path, data_type, policy)
                    
                    # Check for deletion
                    elif policy.delete_after and self._should_delete(file_age, policy.delete_after):
                        self._delete_file(file_path, data_type, policy)
                
                except Exception as e:
                    print(f"Error processing file {file_path}: {e}")
    
    def _should_exclude_file(self, file_name: str, exceptions: List[str]) -> bool:
        """Check if file should be excluded from retention."""
        for pattern in exceptions:
            if self._match_pattern(file_name, pattern):
                return True
        return False
    
    def _match_pattern(self, file_name: str, pattern: str) -> bool:
        """Simple pattern matching (supports wildcards)."""
        import fnmatch
        return fnmatch.fnmatch(file_name.lower(), pattern.lower())
    
    def _should_archive(self, file_age: timedelta, archive_after: RetentionPeriod) -> bool:
        """Check if file should be archived."""
        archive_threshold = self._get_timedelta(archive_after)
        return file_age >= archive_threshold
    
    def _should_compress(self, file_age: timedelta, compress_after: RetentionPeriod) -> bool:
        """Check if file should be compressed."""
        compress_threshold = self._get_timedelta(compress_after)
        return file_age >= compress_threshold
    
    def _should_delete(self, file_age: timedelta, delete_after: RetentionPeriod) -> bool:
        """Check if file should be deleted."""
        delete_threshold = self._get_timedelta(delete_after)
        return file_age >= delete_threshold
    
    def _get_timedelta(self, period: RetentionPeriod) -> timedelta:
        """Convert retention period to timedelta."""
        mapping = {
            RetentionPeriod.IMMEDIATE: timedelta(minutes=1),
            RetentionPeriod.ONE_DAY: timedelta(days=1),
            RetentionPeriod.ONE_WEEK: timedelta(weeks=1),
            RetentionPeriod.ONE_MONTH: timedelta(days=30),
            RetentionPeriod.THREE_MONTHS: timedelta(days=90),
            RetentionPeriod.SIX_MONTHS: timedelta(days=180),
            RetentionPeriod.ONE_YEAR: timedelta(days=365),
            RetentionPeriod.TWO_YEARS: timedelta(days=730),
            RetentionPeriod.SEVEN_YEARS: timedelta(days=2555),
            RetentionPeriod.PERMANENT: timedelta(days=36500)  # 100 years
        }
        return mapping.get(period, timedelta(days=365))
    
    def _archive_file(self, file_path: str, data_type: DataType, policy: RetentionPolicy):
        """Archive a file."""
        if not self.config.get('archive_enabled', True):
            return
        
        try:
            # Create archive path
            relative_path = os.path.relpath(file_path, f"data/active/{data_type.value}")
            archive_dir = f"data/archive/{data_type.value}/{datetime.now().strftime('%Y/%m')}"
            os.makedirs(archive_dir, exist_ok=True)
            
            archive_path = os.path.join(archive_dir, os.path.basename(relative_path))
            
            # Move file to archive
            shutil.move(file_path, archive_path)
            
            # Create archive record
            record_id = f"ARCH_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{str(uuid.uuid4())[:8]}"
            
            record = ArchiveRecord(
                record_id=record_id,
                data_type=data_type,
                original_path=file_path,
                archive_path=archive_path,
                archived_at=datetime.now(),
                file_size=os.path.getsize(archive_path),
                compressed_size=os.path.getsize(archive_path),
                retention_period=policy.retention_period,
                expires_at=datetime.now() + self._get_timedelta(policy.retention_period),
                status=ArchiveStatus.ARCHIVED,
                metadata={
                    'original_relative_path': relative_path,
                    'policy': policy.description
                }
            )
            
            self.archive_records[record_id] = record
            self._save_archive_records()
            
            print(f"Archived: {file_path} -> {archive_path}")
            
        except Exception as e:
            print(f"Error archiving file {file_path}: {e}")
    
    def _compress_file(self, file_path: str, data_type: DataType, policy: RetentionPolicy):
        """Compress a file."""
        if not self.config.get('compression_enabled', True):
            return
        
        try:
            import gzip
            
            # Create compressed file
            compressed_path = file_path + '.gz'
            
            with open(file_path, 'rb') as f_in:
                with gzip.open(compressed_path, 'wb') as f_out:
                    shutil.copyfileobj(f_in, f_out)
            
            # Verify compression and remove original
            if os.path.exists(compressed_path) and os.path.getsize(compressed_path) > 0:
                os.remove(file_path)
                
                # Update archive record if exists
                for record in self.archive_records.values():
                    if record.original_path == file_path:
                        record.compressed_size = os.path.getsize(compressed_path)
                        record.status = ArchiveStatus.COMPRESSED
                        break
                
                print(f"Compressed: {file_path}")
            
        except Exception as e:
            print(f"Error compressing file {file_path}: {e}")
    
    def _delete_file(self, file_path: str, data_type: DataType, policy: RetentionPolicy):
        """Delete a file."""
        try:
            # Backup before deletion if configured
            if self.config.get('backup_before_delete', True):
                self._backup_file(file_path)
            
            # Move to deleted folder (soft delete)
            deleted_dir = f"data/deleted/{data_type.value}/{datetime.now().strftime('%Y/%m')}"
            os.makedirs(deleted_dir, exist_ok=True)
            
            deleted_path = os.path.join(deleted_dir, os.path.basename(file_path))
            shutil.move(file_path, deleted_path)
            
            print(f"Deleted: {file_path} -> {deleted_path}")
            
        except Exception as e:
            print(f"Error deleting file {file_path}: {e}")
    
    def _backup_file(self, file_path: str):
        """Create backup of file before deletion."""
        try:
            backup_dir = f"data/backup/{datetime.now().strftime('%Y/%m/%d')}"
            os.makedirs(backup_dir, exist_ok=True)
            
            backup_path = os.path.join(backup_dir, os.path.basename(file_path))
            shutil.copy2(file_path, backup_path)
            
        except Exception as e:
            print(f"Error backing up file {file_path}: {e}")
    
    def _cleanup_archive_records(self):
        """Clean up expired archive records."""
        current_time = datetime.now()
        expired_records = []
        
        for record_id, record in self.archive_records.items():
            if current_time > record.expires_at:
                expired_records.append(record_id)
        
        for record_id in expired_records:
            record = self.archive_records[record_id]
            
            # Delete the archived file
            if os.path.exists(record.archive_path):
                os.remove(record.archive_path)
            
            # Remove record
            del self.archive_records[record_id]
        
        if expired_records:
            self._save_archive_records()
            print(f"Cleaned up {len(expired_records)} expired archive records")
    
    def _check_archive_size_limits(self):
        """Check and enforce archive size limits."""
        max_size_gb = self.config.get('max_archive_size_gb', 100)
        max_size_bytes = max_size_gb * 1024 * 1024 * 1024
        
        archive_size = 0
        for root, dirs, files in os.walk("data/archive"):
            for file in files:
                file_path = os.path.join(root, file)
                try:
                    archive_size += os.path.getsize(file_path)
                except:
                    pass
        
        if archive_size > max_size_bytes:
            print(f"Archive size ({archive_size / (1024**3):.2f} GB) exceeds limit ({max_size_gb} GB)")
            # Implement cleanup strategy (oldest files first)
            self._cleanup_old_archives()
    
    def _cleanup_old_archives(self):
        """Clean up old archives to free space."""
        # Sort archive records by age (oldest first)
        sorted_records = sorted(
            self.archive_records.values(),
            key=lambda r: r.archived_at
        )
        
        # Remove oldest archives until size limit is met
        for record in sorted_records:
            if os.path.exists(record.archive_path):
                os.remove(record.archive_path)
                del self.archive_records[record.record_id]
            
            # Check if we're under the limit now
            current_size = 0
            for root, dirs, files in os.walk("data/archive"):
                for file in files:
                    file_path = os.path.join(root, file)
                    try:
                        current_size += os.path.getsize(file_path)
                    except:
                        pass
            
            max_size_bytes = self.config.get('max_archive_size_gb', 100) * 1024 * 1024 * 1024
            if current_size < max_size_bytes * 0.8:  # Leave 20% buffer
                break
        
        self._save_archive_records()
        print("Cleaned up old archives to meet size limits")
    
    def get_retention_status(self) -> Dict:
        """Get current retention status."""
        status = {
            'enabled': self.config.get('enabled', True),
            'last_check': datetime.now().isoformat(),
            'archive_size_gb': 0,
            'active_files': 0,
            'archived_files': len(self.archive_records),
            'policies': {}
        }
        
        # Calculate archive size
        archive_size = 0
        for root, dirs, files in os.walk("data/archive"):
            for file in files:
                file_path = os.path.join(root, file)
                try:
                    archive_size += os.path.getsize(file_path)
                except:
                    pass
        
        status['archive_size_gb'] = archive_size / (1024**3)
        
        # Count active files
        for data_type in DataType:
            data_path = f"data/active/{data_type.value}"
            if os.path.exists(data_path):
                for root, dirs, files in os.walk(data_path):
                    status['active_files'] += len(files)
        
        # Add policy information
        for data_type, policy in self.policies.items():
            status['policies'][data_type.value] = {
                'retention_period': policy.retention_period.value,
                'archive_after': policy.archive_after.value if policy.archive_after else None,
                'compress_after': policy.compress_after.value if policy.compress_after else None,
                'delete_after': policy.delete_after.value if policy.delete_after else None
            }
        
        return status
    
    def add_custom_policy(self, data_type: str, policy: RetentionPolicy):
        """Add custom retention policy."""
        try:
            enum_data_type = DataType(data_type)
            self.policies[enum_data_type] = policy
            return True
        except ValueError:
            return False
    
    def update_policy(self, data_type: str, **kwargs):
        """Update existing retention policy."""
        try:
            enum_data_type = DataType(data_type)
            if enum_data_type in self.policies:
                policy = self.policies[enum_data_type]
                for key, value in kwargs.items():
                    if hasattr(policy, key):
                        setattr(policy, key, value)
                return True
        except ValueError:
            pass
        return False
    
    def _load_archive_records(self):
        """Load archive records from storage."""
        try:
            records_file = "config/archive_records.json"
            if os.path.exists(records_file):
                with open(records_file, 'r') as f:
                    data = json.load(f)
                    
                    for record_id, record_dict in data.items():
                        record = ArchiveRecord(
                            record_id=record_id,
                            data_type=DataType(record_dict['data_type']),
                            original_path=record_dict['original_path'],
                            archive_path=record_dict['archive_path'],
                            archived_at=datetime.fromisoformat(record_dict['archived_at']),
                            file_size=record_dict['file_size'],
                            compressed_size=record_dict['compressed_size'],
                            retention_period=RetentionPeriod(record_dict['retention_period']),
                            expires_at=datetime.fromisoformat(record_dict['expires_at']),
                            status=ArchiveStatus(record_dict['status']),
                            metadata=record_dict.get('metadata', {})
                        )
                        self.archive_records[record_id] = record
        except Exception as e:
            print(f"Error loading archive records: {e}")
    
    def _save_archive_records(self):
        """Save archive records to storage."""
        try:
            records_file = "config/archive_records.json"
            os.makedirs(os.path.dirname(records_file), exist_ok=True)
            
            records_data = {}
            for record_id, record in self.archive_records.items():
                records_data[record_id] = {
                    'record_id': record.record_id,
                    'data_type': record.data_type.value,
                    'original_path': record.original_path,
                    'archive_path': record.archive_path,
                    'archived_at': record.archived_at.isoformat(),
                    'file_size': record.file_size,
                    'compressed_size': record.compressed_size,
                    'retention_period': record.retention_period.value,
                    'expires_at': record.expires_at.isoformat(),
                    'status': record.status.value,
                    'metadata': record.metadata
                }
            
            with open(records_file, 'w') as f:
                json.dump(records_data, f, indent=2)
        except Exception as e:
            print(f"Error saving archive records: {e}")
    
    def stop_scheduler(self):
        """Stop the retention scheduler."""
        self.scheduler_running = False
        schedule.clear()

# Global retention manager instance
_global_retention_manager = None

def get_retention_manager() -> RetentionManager:
    """Get the global retention manager instance."""
    global _global_retention_manager
    if _global_retention_manager is None:
        _global_retention_manager = RetentionManager()
    return _global_retention_manager
