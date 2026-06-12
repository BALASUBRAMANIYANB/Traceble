import pytest
import tempfile
import os
from unittest.mock import patch, MagicMock
import pandas as pd
from pipeline.correlator import load_all_events, save_timeline
from pipeline.analyzer import analyze
from pipeline.enricher import enrich_timeline

def test_load_all_events_empty_directory():
    """Test loading events from empty directory"""
    with tempfile.TemporaryDirectory() as temp_dir:
        with patch.dict(os.environ, {'PARSED_OUTPUT': temp_dir}):
            df = load_all_events()
            assert df.empty

def test_load_all_events_with_data():
    """Test loading events from JSON files"""
    with tempfile.TemporaryDirectory() as temp_dir:
        with patch.dict(os.environ, {'PARSED_OUTPUT': temp_dir}):
            # Create test event files
            test_events = [
                {
                    'timestamp': '2026-03-15T10:00:00',
                    'event_type': 'login_failed',
                    'source': 'auth.log',
                    'description': 'Failed login attempt',
                    'severity': 'medium'
                },
                {
                    'timestamp': '2026-03-15T10:05:00',
                    'event_type': 'suspicious_command',
                    'source': 'bash_history',
                    'description': 'Suspicious command executed',
                    'severity': 'high'
                }
            ]
            
            # Write events to JSON file
            events_file = os.path.join(temp_dir, 'test_events.json')
            with open(events_file, 'w') as f:
                json.dump(test_events, f)
            
            df = load_all_events()
            assert not df.empty
            assert len(df) == 2
            assert 'timestamp' in df.columns
            assert 'event_type' in df.columns

def test_save_timeline_functionality():
    """Test timeline saving functionality"""
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create test dataframe
        df = pd.DataFrame([
            {
                'timestamp': '2026-03-15T10:00:00',
                'event_type': 'login_failed',
                'source': 'auth.log',
                'description': 'Failed login attempt',
                'severity': 'medium'
            }
        ])
        
        timeline_file = os.path.join(temp_dir, 'test_timeline.json')
        save_timeline(df, timeline_file)
        
        # Verify file was created and contains data
        assert os.path.exists(timeline_file)
        with open(timeline_file, 'r') as f:
            saved_data = json.load(f)
        assert len(saved_data) == 1
        assert saved_data[0]['event_type'] == 'login_failed'

def test_save_timeline_empty_dataframe():
    """Test saving empty timeline"""
    with tempfile.TemporaryDirectory() as temp_dir:
        df = pd.DataFrame()
        timeline_file = os.path.join(temp_dir, 'empty_timeline.json')
        save_timeline(df, timeline_file)
        
        assert os.path.exists(timeline_file)
        with open(timeline_file, 'r') as f:
            content = f.read()
        assert content == '[]'

def test_analyzer_functionality():
    """Test event analysis functionality"""
    # Create test dataframe with various event types
    df = pd.DataFrame([
        {
            'timestamp': '2026-03-15T10:00:00',
            'event_type': 'login_failed',
            'source': 'auth.log',
            'description': 'Failed login attempt',
            'severity': 'info'  # Will be upgraded by analyzer
        },
        {
            'timestamp': '2026-03-15T10:05:00',
            'event_type': 'audit_log_cleared',
            'source': 'Security.evtx',
            'description': 'Audit log cleared',
            'severity': 'info'  # Will be upgraded to critical
        },
        {
            'timestamp': '2026-03-15T02:00:00',  # Off-hours
            'event_type': 'suspicious_command',
            'source': 'bash_history',
            'description': 'Suspicious command executed',
            'severity': 'info'  # Will be upgraded
        }
    ])
    
    analyzed_df = analyze(df)
    assert not analyzed_df.empty
    assert len(analyzed_df) == 3
    
    # Check severity upgrades
    critical_events = analyzed_df[analyzed_df['severity'] == 'critical']
    assert len(critical_events) == 1  # audit_log_cleared
    
    # Check for MITRE mapping
    assert 'mitre_tag' in analyzed_df.columns
    mitre_mapped = analyzed_df[analyzed_df['mitre_tag'] != '']
    assert len(mitre_mapped) > 0

def test_analyzer_empty_dataframe():
    """Test analyzer with empty dataframe"""
    df = pd.DataFrame()
    result = analyze(df)
    assert result.empty

def test_enricher_functionality():
    """Test timeline enrichment functionality"""
    # Create test dataframe
    df = pd.DataFrame([
        {
            'timestamp': '2026-03-15T10:00:00',
            'event_type': 'suspicious_connection',
            'source': 'netstat',
            'description': 'Connection to suspicious IP',
            'severity': 'medium',
            'raw': {'foreign_ip': '192.168.1.100'}  # Mock IP
        }
    ])
    
    # Mock the IP checking function to avoid external API calls
    with patch('pipeline.enricher.check_ip') as mock_check_ip:
        mock_check_ip.return_value = {
            'abuse_score': 50,
            'country': 'US',
            'isp': 'Test ISP',
            'total_reports': 10,
            'is_malicious': True
        }
        
        enriched = enrich_timeline(df)
        assert len(enriched) == 1
        assert enriched[0]['severity'] == 'critical'  # Upgraded due to malicious IP
        assert 'threat_intel' in enriched[0]

def test_enricher_empty_dataframe():
    """Test enricher with empty dataframe"""
    df = pd.DataFrame()
    enriched = enrich_timeline(df)
    assert enriched == []
