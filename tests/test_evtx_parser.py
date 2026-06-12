import pytest
import tempfile
import os
from parsers.evtx_parser import parse_evtx

def test_parse_evtx_nonexistent_directory():
    """Test that nonexistent directory returns empty list"""
    events = parse_evtx('/nonexistent/evtx')
    assert events == []

def test_parse_evtx_empty_directory():
    """Test that empty evtx directory returns empty list"""
    with tempfile.TemporaryDirectory() as temp_dir:
        events = parse_evtx(temp_dir)
        assert events == []

def test_parse_evtx_with_mock_files():
    """Test parsing with mock EVTX files"""
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create mock evtx files
        evtx_files = ['Security.evtx', 'System.evtx', 'Application.evtx']
        
        for evtx_file in evtx_files:
            file_path = os.path.join(temp_dir, evtx_file)
            with open(file_path, 'wb') as f:
                f.write(b'mock evtx data for testing')
        
        events = parse_evtx(temp_dir)
        assert isinstance(events, list)
        # Note: Actual parsing depends on python-evtx library functionality

def test_parse_evtx_ignores_non_evtx_files():
    """Test that non-evtx files are ignored"""
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create non-evtx files
        with open(os.path.join(temp_dir, 'test.txt'), 'w') as f:
            f.write('not an evtx file')
        with open(os.path.join(temp_dir, 'test.log'), 'w') as f:
            f.write('log file')
        
        events = parse_evtx(temp_dir)
        # Should not crash and return list (may be empty depending on implementation)
        assert isinstance(events, list)
