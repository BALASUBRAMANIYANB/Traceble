import pytest
import tempfile
import os
from unittest.mock import patch, MagicMock
from parsers.disk_image_parser import parse_disk_image, check_tool_available, basic_file_carving

def test_parse_disk_image_nonexistent():
    """Test parsing nonexistent disk image"""
    events = parse_disk_image('/nonexistent/image.dd')
    assert events == []

def test_parse_disk_image_with_sleuthkit():
    """Test parsing disk image with Sleuth Kit available"""
    with patch('parsers.disk_image_parser.check_tool_available') as mock_check:
        mock_check.return_value = True
        
        with patch('subprocess.run') as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout='/file1.txt\n/file2.exe\n')
            
            with tempfile.NamedTemporaryFile(suffix='.dd', delete=False) as f:
                f.write(b'mock disk image data')
                temp_file = f.name
            
            try:
                events = parse_disk_image(temp_file)
                assert len(events) > 0
                
                # Should have disk image analysis event
                analysis_events = [e for e in events if e['event_type'] == 'disk_image_analysis']
                assert len(analysis_events) > 0
                
                # Should have file events from Sleuth Kit
                file_events = [e for e in events if e['event_type'] == 'file_in_image']
                assert len(file_events) > 0
                
            finally:
                os.unlink(temp_file)

def test_parse_disk_image_without_sleuthkit():
    """Test parsing disk image without Sleuth Kit (fallback to carving)"""
    with patch('parsers.disk_image_parser.check_tool_available') as mock_check:
        mock_check.return_value = False
        
        with tempfile.NamedTemporaryFile(suffix='.dd', delete=False) as f:
            # Mock disk image with file signatures
            mock_data = b'random data' + b'\x50\x4B\x03\x04' + b'more data' + b'\x4D\x5A' + b'exe data'
            f.write(mock_data)
            temp_file = f.name
        
        try:
            events = parse_disk_image(temp_file)
            assert len(events) > 0
            
            # Should have disk image analysis event
            analysis_events = [e for e in events if e['event_type'] == 'disk_image_analysis']
            assert len(analysis_events) > 0
            
            # Should have file signature events from carving
            signature_events = [e for e in events if e['event_type'] == 'file_signature_found']
            assert len(signature_events) > 0
            
        finally:
            os.unlink(temp_file)

def test_check_tool_available():
    """Test tool availability checking"""
    with patch('subprocess.run') as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout='fls version 3.0')
        
        available = check_tool_available('fls')
        assert available == True

def test_check_tool_unavailable():
    """Test tool availability when tool is missing"""
    with patch('subprocess.run') as mock_run:
        mock_run.side_effect = FileNotFoundError()
        
        available = check_tool_available('nonexistent_tool')
        assert available == False

def test_basic_file_carving():
    """Test basic file carving functionality"""
    with tempfile.NamedTemporaryFile(delete=False) as f:
        # Mock file with various signatures
        mock_data = (
            b'random data' +
            b'\x50\x4B\x03\x04' +  # ZIP signature
            b'zip content' +
            b'\x4D\x5A' +  # PE/Windows executable signature
            b'exe content' +
            b'password secret123 http://example.com 192.168.1.100'
        )
        f.write(mock_data)
        temp_file = f.name
    
    try:
        events = basic_file_carving(temp_file)
        assert len(events) > 0
        
        # Should find ZIP signature
        zip_events = [e for e in events if e['file_type'] == 'ZIP archive']
        assert len(zip_events) > 0
        
        # Should find executable signature
        exe_events = [e for e in events if e['file_type'] == 'Windows executable']
        assert len(exe_events) > 0
        
        # Should find evidence patterns
        evidence_events = [e for e in events if e['event_type'] == 'evidence_pattern_found']
        assert len(evidence_events) > 0
        
    finally:
        os.unlink(temp_file)

def test_parse_disk_image_different_formats():
    """Test parsing different disk image formats"""
    formats = ['.dd', '.img', '.E01']
    
    for fmt in formats:
        with tempfile.NamedTemporaryFile(suffix=fmt, delete=False) as f:
            f.write(b'mock disk image data with registry signature regf')
            temp_file = f.name
        
        try:
            events = parse_disk_image(temp_file)
            assert len(events) > 0
            
            # Should have basic analysis event
            analysis_events = [e for e in events if e['event_type'] == 'disk_image_analysis']
            assert len(analysis_events) > 0
            
        finally:
            os.unlink(temp_file)

def test_parse_disk_image_with_artifacts():
    """Test parsing disk image with forensic artifacts"""
    with tempfile.NamedTemporaryFile(suffix='.dd', delete=False) as f:
        # Mock disk image with various forensic artifacts
        mock_data = (
            b'regf' +  # Registry signature
            b'registry data' +
            b'EvtX' +  # Event log signature
            b'event log data' +
            b'SCCA' +  # Prefetch signature
            b'prefetch data'
        )
        f.write(mock_data)
        temp_file = f.name
    
    try:
        events = parse_disk_image(temp_file)
        assert len(events) > 0
        
        # Should find registry hive
        registry_events = [e for e in events if e['event_type'] == 'registry_hive_found']
        assert len(registry_events) > 0
        
        # Should find event log
        log_events = [e for e in events if e['event_type'] == 'event_log_found']
        assert len(log_events) > 0
        
        # Should find prefetch
        prefetch_events = [e for e in events if e['event_type'] == 'prefetch_found']
        assert len(prefetch_events) > 0
        
    finally:
        os.unlink(temp_file)

def test_mount_disk_image_linux():
    """Test mounting disk image on Linux"""
    with patch('os.name', 'nt'):  # Mock Windows
        with patch('subprocess.run') as mock_run:
            result = parse_disk_image.mount_disk_image('/path/to/image.dd')
            assert result is None  # Should return None on Windows without OSFMount

def test_unmount_disk_image():
    """Test unmounting disk image"""
    with patch('os.path.exists', return_value=True):
        with patch('subprocess.run') as mock_run:
            with patch('os.rmdir') as mock_rmdir:
                parse_disk_image.unmount_disk_image('/mnt/point')
                mock_rmdir.assert_called_once()

def test_parse_disk_image_large_file():
    """Test parsing large disk image (should limit read size)"""
    with tempfile.NamedTemporaryFile(suffix='.dd', delete=False) as f:
        # Create a large file (larger than 50MB)
        f.write(b'x' * (60 * 1024 * 1024))  # 60MB
        temp_file = f.name
    
    try:
        with patch('parsers.disk_image_parser.check_tool_available') as mock_check:
            mock_check.return_value = False  # Force carving mode
            
            events = parse_disk_image(temp_file)
            assert len(events) > 0
            
            # Should still work with large files (limited read)
            analysis_events = [e for e in events if e['event_type'] == 'disk_image_analysis']
            assert len(analysis_events) > 0
            
    finally:
        os.unlink(temp_file)
