import pytest
import tempfile
import os
from parsers.registry_parser import parse_registry, parse_registry_hive

def test_parse_registry_basic_functionality():
    """Test basic registry parsing functionality"""
    events = parse_registry('dummy_path')
    assert isinstance(events, list)

def test_parse_registry_hive_nonexistent_file():
    """Test that nonexistent hive file returns empty list"""
    events = parse_registry_hive('/nonexistent/hive.reg')
    assert events == []

def test_parse_registry_hive_reg_file():
    """Test parsing of .reg files"""
    with tempfile.TemporaryDirectory() as temp_dir:
        reg_file = os.path.join(temp_dir, 'test.reg')
        
        # Create a mock .reg file content
        reg_content = r'''Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"TestProgram"="C:\\Program Files\\Test\\test.exe"

[HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs]
"RecentFile1"="C:\\Users\\Test\\Documents\\document.txt"
'''
        
        with open(reg_file, 'w', encoding='utf-16le') as f:
            f.write(reg_content)
        
        events = parse_registry_hive(reg_file)
        assert len(events) > 0
        
        # Check for Run key detection (persistence)
        run_events = [e for e in events if e['event_type'] == 'persistence']
        assert len(run_events) > 0
        assert 'TestProgram' in str(run_events[0]['description'])
        
        # Check for RecentDocs detection (user activity)
        recent_events = [e for e in events if e['event_type'] == 'user_activity']
        assert len(recent_events) > 0

def test_parse_registry_hive_suspicious_values():
    """Test detection of suspicious registry values"""
    with tempfile.TemporaryDirectory() as temp_dir:
        reg_file = os.path.join(temp_dir, 'suspicious.reg')
        
        # Create .reg file with suspicious values
        reg_content = r'''Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run]
"MaliciousCmd"="cmd.exe /c powershell -enc ..."
"SuspiciousScript"="wscript.exe //E:vbscript ..."
'''
        
        with open(reg_file, 'w', encoding='utf-16le') as f:
            f.write(reg_content)
        
        events = parse_registry_hive(reg_file)
        
        # Should detect suspicious registry values
        suspicious_events = [e for e in events if e['event_type'] == 'suspicious_registry_value']
        assert len(suspicious_events) > 0
        assert suspicious_events[0]['severity'] == 'high'

def test_parse_registry_hive_hive_file():
    """Test handling of .hive files"""
    with tempfile.TemporaryDirectory() as temp_dir:
        hive_file = os.path.join(temp_dir, 'test.hive')
        
        # Create a mock hive file
        with open(hive_file, 'wb') as f:
            f.write(b'mock hive data')
        
        events = parse_registry_hive(hive_file)
        assert len(events) == 1
        assert events[0]['event_type'] == 'registry_hive'
        assert 'requires specialized parsing tools' in events[0]['note']

def test_parse_registry_hive_empty_file():
    """Test parsing of empty .reg file"""
    with tempfile.TemporaryDirectory() as temp_dir:
        reg_file = os.path.join(temp_dir, 'empty.reg')
        
        with open(reg_file, 'w', encoding='utf-16le') as f:
            f.write('Windows Registry Editor Version 5.00\n\n')
        
        events = parse_registry_hive(reg_file)
        assert isinstance(events, list)
