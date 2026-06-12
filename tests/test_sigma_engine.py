import pytest
import pandas as pd
import tempfile
import os
from pipeline.sigma_engine import SigmaRuleEngine, create_sample_sigma_rules

def test_sigma_rule_engine_initialization():
    """Test Sigma rule engine initialization"""
    engine = SigmaRuleEngine()
    assert len(engine.rules) > 0
    assert engine.sigma_rules_dir is not None

def test_sigma_rule_engine_with_custom_rules():
    """Test Sigma rule engine with custom rules directory"""
    with tempfile.TemporaryDirectory() as temp_dir:
        engine = SigmaRuleEngine(temp_dir)
        assert engine.sigma_rules_dir == temp_dir

def test_match_events_against_rules():
    """Test matching events against Sigma rules"""
    engine = SigmaRuleEngine()
    
    # Create test events
    events = [
        {
            'timestamp': '2026-03-15T10:00:00',
            'event_type': 'login_failed',
            'source': 'auth.log',
            'description': 'Failed password for root from 192.168.1.100'
        },
        {
            'timestamp': '2026-03-15T10:05:00',
            'event_type': 'audit_log_cleared',
            'source': 'Security.evtx',
            'description': 'Audit log cleared'
        },
        {
            'timestamp': '2026-03-15T10:10:00',
            'event_type': 'shell_command',
            'source': 'bash_history',
            'description': 'powershell -enc ...'
        }
    ]
    
    matches = engine.match_events_against_rules(events)
    assert len(matches) > 0
    
    # Should match failed login rule
    login_matches = [m for m in matches if 'login' in m['sigma_rule_title'].lower()]
    assert len(login_matches) > 0
    
    # Should match audit log cleared rule
    audit_matches = [m for m in matches if 'audit' in m['sigma_rule_title'].lower()]
    assert len(audit_matches) > 0
    
    # Should match PowerShell rule
    powershell_matches = [m for m in matches if 'powershell' in m['sigma_rule_title'].lower()]
    assert len(powershell_matches) > 0

def test_match_selection_basic():
    """Test basic selection matching"""
    engine = SigmaRuleEngine()
    
    event = {
        'event_type': 'login_failed',
        'source': 'auth.log'
    }
    
    selection = {
        'event_type': 'login_failed',
        'source': 'auth.log'
    }
    
    assert engine._match_selection(event, selection) == True

def test_match_selection_wildcard():
    """Test wildcard selection matching"""
    engine = SigmaRuleEngine()
    
    event = {
        'description': 'powershell -enc something'
    }
    
    selection = {
        'description': '*powershell* -enc*'
    }
    
    assert engine._match_selection(event, selection) == True

def test_match_selection_no_match():
    """Test selection matching with no match"""
    engine = SigmaRuleEngine()
    
    event = {
        'event_type': 'login_success',
        'source': 'auth.log'
    }
    
    selection = {
        'event_type': 'login_failed',
        'source': 'auth.log'
    }
    
    assert engine._match_selection(event, selection) == False

def test_map_sigma_level():
    """Test Sigma level mapping"""
    engine = SigmaRuleEngine()
    
    assert engine._map_sigma_level('critical') == 'critical'
    assert engine._map_sigma_level('high') == 'high'
    assert engine._map_sigma_level('medium') == 'medium'
    assert engine._map_sigma_level('low') == 'info'
    assert engine._map_sigma_level('informational') == 'info'
    assert engine._map_sigma_level('unknown') == 'medium'

def test_analyze_timeline_with_dataframe():
    """Test timeline analysis with dataframe"""
    engine = SigmaRuleEngine()
    
    # Create test dataframe
    df = pd.DataFrame([
        {
            'timestamp': '2026-03-15T10:00:00',
            'event_type': 'login_failed',
            'source': 'auth.log',
            'description': 'Failed password for root'
        },
        {
            'timestamp': '2026-03-15T10:05:00',
            'event_type': 'audit_log_cleared',
            'source': 'Security.evtx',
            'description': 'Audit log cleared'
        }
    ])
    
    result_df = engine.analyze_timeline(df)
    assert len(result_df) > len(df)  # Should have Sigma rule matches
    
    # Check for sigma rule matches
    sigma_matches = result_df[result_df['event_type'] == 'sigma_rule_match']
    assert len(sigma_matches) > 0

def test_analyze_timeline_empty_dataframe():
    """Test timeline analysis with empty dataframe"""
    engine = SigmaRuleEngine()
    
    df = pd.DataFrame()
    result_df = engine.analyze_timeline(df)
    assert result_df.empty

def test_generate_sigma_report_empty():
    """Test generating Sigma report with no matches"""
    engine = SigmaRuleEngine()
    
    report = engine.generate_sigma_report([])
    assert report['total_matches'] == 0
    assert report['severity_breakdown'] == {}
    assert report['rule_breakdown'] == {}
    assert report['mitre_breakdown'] == {}

def test_generate_sigma_report_with_matches():
    """Test generating Sigma report with matches"""
    engine = SigmaRuleEngine()
    
    matches = [
        {
            'severity': 'high',
            'sigma_rule_title': 'Failed Login Brute Force',
            'mitre_techniques': ['T1110']
        },
        {
            'severity': 'critical',
            'sigma_rule_title': 'Audit Log Cleared',
            'mitre_techniques': ['T1070.001']
        },
        {
            'severity': 'high',
            'sigma_rule_title': 'Failed Login Brute Force',
            'mitre_techniques': ['T1110']
        }
    ]
    
    report = engine.generate_sigma_report(matches)
    assert report['total_matches'] == 3
    assert report['severity_breakdown']['high'] == 2
    assert report['severity_breakdown']['critical'] == 1
    assert report['rule_breakdown']['Failed Login Brute Force'] == 2
    assert report['mitre_breakdown']['T1110'] == 2

def test_create_sample_sigma_rules():
    """Test creating sample Sigma rules"""
    rules_file = create_sample_sigma_rules()
    
    assert os.path.exists(rules_file)
    assert rules_file.endswith('.yml')
    
    # Clean up
    if os.path.exists(rules_file):
        os.unlink(rules_file)
        # Remove directory if empty
        rules_dir = os.path.dirname(rules_file)
        if os.path.exists(rules_dir) and not os.listdir(rules_dir):
            os.rmdir(rules_dir)
