import pytest
import tempfile
import os
from unittest.mock import patch
import pandas as pd
from report.generator import generate_report

def test_generate_report_basic_functionality():
    """Test basic report generation functionality"""
    with tempfile.TemporaryDirectory() as temp_dir:
        with patch.dict(os.environ, {'REPORT_OUTPUT': temp_dir}):
            # Create test dataframe
            df = pd.DataFrame([
                {
                    'timestamp': '2026-03-15T10:00:00',
                    'event_type': 'login_failed',
                    'source': 'auth.log',
                    'description': 'Failed login attempt',
                    'severity': 'medium'
                },
                {
                    'timestamp': '2026-03-15T10:05:00',
                    'event_type': 'audit_log_cleared',
                    'source': 'Security.evtx',
                    'description': 'Audit log cleared',
                    'severity': 'critical'
                }
            ])
            
            report_path = generate_report(df, 'TEST001')
            
            # Verify report was created
            assert os.path.exists(report_path)
            assert report_path.endswith('.pdf')
            assert 'TEST001' in report_path

def test_generate_report_empty_dataframe():
    """Test report generation with empty dataframe"""
    with tempfile.TemporaryDirectory() as temp_dir:
        with patch.dict(os.environ, {'REPORT_OUTPUT': temp_dir}):
            df = pd.DataFrame()
            report_path = generate_report(df, 'TEST002')
            
            assert os.path.exists(report_path)

def test_generate_report_different_severities():
    """Test report generation with different severity levels"""
    with tempfile.TemporaryDirectory() as temp_dir:
        with patch.dict(os.environ, {'REPORT_OUTPUT': temp_dir}):
            df = pd.DataFrame([
                {
                    'timestamp': '2026-03-15T10:00:00',
                    'event_type': 'login_failed',
                    'source': 'auth.log',
                    'description': 'Failed login attempt',
                    'severity': 'critical'
                },
                {
                    'timestamp': '2026-03-15T10:05:00',
                    'event_type': 'suspicious_command',
                    'source': 'bash_history',
                    'description': 'Suspicious command',
                    'severity': 'high'
                },
                {
                    'timestamp': '2026-03-15T10:10:00',
                    'event_type': 'normal_activity',
                    'source': 'system.log',
                    'description': 'Normal system activity',
                    'severity': 'info'
                }
            ])
            
            report_path = generate_report(df, 'TEST003')
            assert os.path.exists(report_path)
