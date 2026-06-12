import pytest
import tempfile
import os
from parsers.memory_parser import parse_hibernation_file, parse_crash_dump, analyze_memory_artifacts

def test_parse_hibernation_file_nonexistent():
    """Test parsing nonexistent hibernation file"""
    events = parse_hibernation_file('/nonexistent/hiberfil.sys')
    assert events == []

def test_parse_hibernation_file_with_data():
    """Test parsing hibernation file with mock data"""
    with tempfile.NamedTemporaryFile(suffix='.sys', delete=False) as f:
        # Mock hibernation file data with process names
        mock_data = b'random data powershell.exe more data cmd.exe more data http://example.com'
        f.write(mock_data)
        temp_file = f.name
    
    try:
        events = parse_hibernation_file(temp_file)
        assert len(events) > 0
        
        # Check for memory forensics event
        memory_events = [e for e in events if e['event_type'] == 'memory_forensics']
        assert len(memory_events) > 0
        
        # Check for process detection
        process_events = [e for e in events if e['event_type'] == 'process_in_memory']
        assert len(process_events) > 0
        
        # Check for URL detection
        url_events = [e for e in events if e['event_type'] == 'url_in_memory']
        assert len(url_events) > 0
        
    finally:
        os.unlink(temp_file)

def test_parse_crash_dump_nonexistent():
    """Test parsing nonexistent crash dump"""
    events = parse_crash_dump('/nonexistent/crash.dmp')
    assert events == []

def test_parse_crash_dump_with_data():
    """Test parsing crash dump with mock data"""
    with tempfile.NamedTemporaryFile(suffix='.dmp', delete=False) as f:
        # Mock crash dump data with exception codes
        mock_data = b'random data 0xC0000005 access violation notepad.exe more data'
        f.write(mock_data)
        temp_file = f.name
    
    try:
        events = parse_crash_dump(temp_file)
        assert len(events) > 0
        
        # Check for crash dump analysis event
        crash_events = [e for e in events if e['event_type'] == 'memory_forensics']
        assert len(crash_events) > 0
        
        # Check for exception detection
        exception_events = [e for e in events if e['event_type'] == 'system_crash']
        assert len(exception_events) > 0
        
        # Check for process detection
        process_events = [e for e in events if e['event_type'] == 'process_in_crash']
        assert len(process_events) > 0
        
    finally:
        os.unlink(temp_file)

def test_analyze_memory_artifacts_empty_directory():
    """Test analyzing memory artifacts in empty directory"""
    with tempfile.TemporaryDirectory() as temp_dir:
        events = analyze_memory_artifacts(temp_dir)
        assert events == []

def test_analyze_memory_artifacts_with_files():
    """Test analyzing memory artifacts with multiple files"""
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create mock hibernation file
        hiber_file = os.path.join(temp_dir, 'hiberfil.sys')
        with open(hiber_file, 'wb') as f:
            f.write(b'mock hibernation data powershell.exe')
        
        # Create mock crash dump
        dump_file = os.path.join(temp_dir, 'crash.dmp')
        with open(dump_file, 'wb') as f:
            f.write(b'mock crash dump data 0xC0000005')
        
        events = analyze_memory_artifacts(temp_dir)
        assert len(events) > 0
        
        # Should find both files
        hiber_events = [e for e in events if 'hiberfil.sys' in e['artifact']]
        dump_events = [e for e in events if 'crash.dmp' in e['artifact']]
        
        assert len(hiber_events) > 0
        assert len(dump_events) > 0
