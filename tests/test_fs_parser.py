import pytest
import tempfile
import os
from parsers.fs_parser import parse_fs

def test_parse_fs_nonexistent_path():
    """Test that nonexistent path returns empty list"""
    events = parse_fs('/nonexistent/path')
    assert events == []

def test_parse_fs_with_temp_directory():
    """Test parsing of file system artifacts"""
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create test files
        test_files = ['test.txt', 'document.pdf', 'program.exe']
        for filename in test_files:
            with open(os.path.join(temp_dir, filename), 'w') as f:
                f.write('test content')
        
        events = parse_fs(temp_dir)
        assert isinstance(events, list)
        assert len(events) >= len(test_files)
        
        # Check for file system events
        fs_events = [e for e in events if e['event_type'] == 'file_access']
        assert len(fs_events) > 0

def test_parse_fs_with_executable_files():
    """Test detection of executable files"""
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create executable file
        exe_file = os.path.join(temp_dir, 'test.exe')
        with open(exe_file, 'wb') as f:
            f.write(b'mock executable content')
        
        events = parse_fs(temp_dir)
        
        # Should detect executable files
        exe_events = [e for e in events if 'executable' in e.get('description', '').lower()]
        assert len(exe_events) > 0

def test_parse_fs_empty_directory():
    """Test parsing of empty directory"""
    with tempfile.TemporaryDirectory() as temp_dir:
        events = parse_fs(temp_dir)
        assert isinstance(events, list)
