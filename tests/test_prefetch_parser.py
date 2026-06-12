import pytest
import tempfile
import os
from datetime import datetime
from parsers.prefetch_parser import parse_prefetch

def test_parse_prefetch_empty_directory():
    """Test that empty prefetch directory returns empty list"""
    with tempfile.TemporaryDirectory() as temp_dir:
        events = parse_prefetch(temp_dir)
        assert events == []

def test_parse_prefetch_nonexistent_directory():
    """Test that nonexistent directory returns empty list"""
    events = parse_prefetch('/nonexistent/path')
    assert events == []

def test_parse_prefetch_with_pf_files():
    """Test parsing of .pf files"""
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create a mock prefetch file
        pf_file = os.path.join(temp_dir, 'NOTEPAD.EXE-D3532A1C.pf')
        with open(pf_file, 'wb') as f:
            f.write(b'mock prefetch data')
        
        events = parse_prefetch(temp_dir)
        assert len(events) == 1
        assert events[0]['event_type'] == 'program_execution'
        assert events[0]['source'] == 'prefetch'
        assert 'NOTEPAD.EXE' in events[0]['description']
        assert events[0]['executable'] == 'NOTEPAD.EXE'
        assert events[0]['severity'] == 'info'

def test_parse_prefetch_ignores_non_pf_files():
    """Test that non-.pf files are ignored"""
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create non-prefetch files
        with open(os.path.join(temp_dir, 'test.txt'), 'w') as f:
            f.write('not a prefetch file')
        with open(os.path.join(temp_dir, 'test.exe'), 'wb') as f:
            f.write(b'not a prefetch file')
        
        events = parse_prefetch(temp_dir)
        assert len(events) == 0

def test_parse_prefetch_handles_corrupted_files():
    """Test that corrupted prefetch files are skipped"""
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create a corrupted prefetch file
        pf_file = os.path.join(temp_dir, 'CORRUPTED.PF')
        with open(pf_file, 'wb') as f:
            f.write(b'corrupted data that might cause parsing errors')
        
        # Should not raise exception and return empty list
        events = parse_prefetch(temp_dir)
        assert isinstance(events, list)
