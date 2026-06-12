import pytest
import tempfile
import os
from unittest.mock import patch, MagicMock
from collector.windows import collect_windows
from collector.linux import collect_linux
from collector.hasher import hash_all

def test_hash_all_functionality():
    """Test file hashing functionality"""
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create test files
        test_file1 = os.path.join(temp_dir, 'test1.txt')
        test_file2 = os.path.join(temp_dir, 'test2.txt')
        
        with open(test_file1, 'w') as f:
            f.write('test content 1')
        with open(test_file2, 'w') as f:
            f.write('test content 2')
        
        # Hash the directory
        hashes = hash_all(temp_dir)
        assert isinstance(hashes, dict)
        assert len(hashes) >= 2
        assert 'test1.txt' in str(hashes)
        assert 'test2.txt' in str(hashes)

def test_hash_all_empty_directory():
    """Test hashing of empty directory"""
    with tempfile.TemporaryDirectory() as temp_dir:
        hashes = hash_all(temp_dir)
        assert isinstance(hashes, dict)

def test_hash_all_nonexistent_directory():
    """Test hashing of nonexistent directory"""
    hashes = hash_all('/nonexistent/directory')
    assert isinstance(hashes, dict)

@patch('platform.system')
def test_collect_windows_mock(mock_platform):
    """Test Windows collector with mocked platform"""
    mock_platform.return_value = 'Windows'
    
    with tempfile.TemporaryDirectory() as temp_dir:
        # Mock the raw artifacts path
        with patch.dict(os.environ, {'RAW_ARTIFACTS': temp_dir}):
            # Mock subprocess calls to avoid actual system calls
            with patch('subprocess.run') as mock_run:
                mock_run.return_value = MagicMock()
                
                # Mock shutil.copy2 to avoid actual file copying
                with patch('shutil.copy2'):
                    with patch('shutil.copytree'):
                        with patch('os.path.exists', return_value=True):
                            collected = collect_windows()
                            
                            assert isinstance(collected, list)
                            assert len(collected) > 0

@patch('platform.system')
def test_collect_linux_mock(mock_platform):
    """Test Linux collector with mocked platform"""
    mock_platform.return_value = 'Linux'
    
    with tempfile.TemporaryDirectory() as temp_dir:
        # Mock the raw artifacts path
        with patch.dict(os.environ, {'RAW_ARTIFACTS': temp_dir}):
            # Mock subprocess calls to avoid actual system calls
            with patch('subprocess.run') as mock_run:
                mock_run.return_value = MagicMock()
                
                # Mock file operations
                with patch('shutil.copy2'):
                    with patch('os.path.exists', return_value=True):
                        with patch('os.listdir', return_value=['testuser']):
                            collected = collect_linux()
                            
                            assert isinstance(collected, list)
                            assert len(collected) > 0
