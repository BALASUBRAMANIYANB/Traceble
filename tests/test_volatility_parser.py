import pytest
import tempfile
import os
from unittest.mock import patch, MagicMock
from parsers.volatility_parser import VolatilityAnalyzer, analyze_memory_with_volatility

def test_volatility_analyzer_initialization():
    """Test Volatility analyzer initialization"""
    analyzer = VolatilityAnalyzer()
    assert isinstance(analyzer, VolatilityAnalyzer)
    assert analyzer.volatility_path is None or isinstance(analyzer.volatility_path, str)

def test_find_volatility_unavailable():
    """Test when Volatility is not available"""
    with patch('subprocess.run') as mock_run:
        mock_run.side_effect = FileNotFoundError()
        
        analyzer = VolatilityAnalyzer()
        assert analyzer.available == False
        assert analyzer.volatility_path is None

def test_find_volatility_available():
    """Test when Volatility is available"""
    with patch('subprocess.run') as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout='vol 3.0')
        
        analyzer = VolatilityAnalyzer()
        assert analyzer.available == True
        assert analyzer.volatility_path == 'vol'

def test_analyze_memory_file_unavailable():
    """Test analyzing memory file when Volatility is unavailable"""
    with patch('subprocess.run') as mock_run:
        mock_run.side_effect = FileNotFoundError()
        
        analyzer = VolatilityAnalyzer()
        assert analyzer.available == False
        
        with tempfile.NamedTemporaryFile(suffix='.dmp') as f:
            events = analyzer.analyze_memory_file(f.name)
            assert len(events) == 1
            assert events[0]['event_type'] == 'volatility_unavailable'

def test_analyze_memory_file_nonexistent():
    """Test analyzing nonexistent memory file"""
    analyzer = VolatilityAnalyzer()
    events = analyzer.analyze_memory_file('/nonexistent/memory.dmp')
    assert events == []

def test_analyze_memory_file_with_volatility():
    """Test analyzing memory file with Volatility available"""
    with patch('subprocess.run') as mock_run:
        # Mock Volatility availability
        mock_run.return_value = MagicMock(returncode=0, stdout='vol 3.0')
        
        analyzer = VolatilityAnalyzer()
        assert analyzer.available == True
        
        # Mock profile detection and analysis commands
        mock_run.side_effect = [
            MagicMock(returncode=0, stdout='Auto detected profile'),  # profile detection
            MagicMock(returncode=0, stdout='PID  Process\n1234 notepad.exe'),  # pslist
            MagicMock(returncode=0, stdout='TCP  127.0.0.1:4444  ESTABLISHED'),  # netstat
            MagicMock(returncode=0, stdout='Process 1234:\n  C:\\Windows\\system32\\kernel32.dll'),  # dlllist
            MagicMock(returncode=0, stdout='Process 1234: notepad.exe -arg1 -arg2'),  # cmdline
            MagicMock(returncode=0, stdout='PATH=C:\\Windows'),  # envars
            MagicMock(returncode=0, stdout='PID  Type  Name\n1234 File  C:\\temp\\file.txt')  # handles
        ]
        
        with tempfile.NamedTemporaryFile(suffix='.dmp') as f:
            events = analyzer.analyze_memory_file(f.name)
            assert len(events) > 0
            
            # Should have memory analysis started event
            analysis_events = [e for e in events if e['event_type'] == 'memory_analysis_started']
            assert len(analysis_events) > 0
            
            # Should have process events
            process_events = [e for e in events if e['event_type'] == 'process_in_memory']
            assert len(process_events) > 0
            
            # Should have network events
            network_events = [e for e in events if e['event_type'] == 'network_in_memory']
            assert len(network_events) > 0

def test_determine_profile_volatility3():
    """Test profile determination with Volatility 3"""
    with patch('subprocess.run') as mock_run:
        mock_run.return_value = MagicMock(returncode=0, stdout='windows.info completed')
        
        analyzer = VolatilityAnalyzer()
        analyzer.volatility_path = 'vol'
        
        with tempfile.NamedTemporaryFile(suffix='.dmp') as f:
            profile = analyzer._determine_profile(f.name)
            assert profile == 'auto'

def test_determine_profile_volatility2():
    """Test profile determination with Volatility 2"""
    with patch('subprocess.run') as mock_run:
        mock_run.return_value = MagicMock(
            returncode=0, 
            stdout='Suggested Profile(s): Win10x64_19041'
        )
        
        analyzer = VolatilityAnalyzer()
        analyzer.volatility_path = 'volatility'
        
        with tempfile.NamedTemporaryFile(suffix='.dmp') as f:
            profile = analyzer._determine_profile(f.name)
            assert profile == 'Win10x64_19041'

def test_assess_process_risk():
    """Test process risk assessment"""
    analyzer = VolatilityAnalyzer()
    
    assert analyzer._assess_process_risk('powershell.exe') == 'high'
    assert analyzer._assess_process_risk('cmd.exe') == 'high'
    assert analyzer._assess_process_risk('svchost.exe') == 'medium'
    assert analyzer._assess_process_risk('notepad.exe') == 'info'

def test_assess_connection_risk():
    """Test connection risk assessment"""
    analyzer = VolatilityAnalyzer()
    
    suspicious_conn = {'remote': '192.168.1.100:4444'}
    assert analyzer._assess_connection_risk(suspicious_conn) == 'high'
    
    external_conn = {'remote': '8.8.8.8:80'}
    assert analyzer._assess_connection_risk(external_conn) == 'medium'
    
    local_conn = {'remote': '127.0.0.1:8080'}
    assert analyzer._assess_connection_risk(local_conn) == 'info'

def test_assess_command_risk():
    """Test command risk assessment"""
    analyzer = VolatilityAnalyzer()
    
    assert analyzer._assess_command_risk('powershell -enc something') == 'high'
    assert analyzer._assess_command_risk('cmd.exe /c dir') == 'high'
    assert analyzer._assess_command_risk('notepad.exe file.txt') == 'info'

def test_is_suspicious_envar():
    """Test suspicious environment variable detection"""
    analyzer = VolatilityAnalyzer()
    
    assert analyzer._is_suspicious_envar('PASSWORD', 'secret123') == True
    assert analyzer._is_suspicious_envar('API_KEY', 'http://malicious.com') == True
    assert analyzer._is_suspicious_envar('PATH', '/usr/bin') == False

def test_parse_pslist_output():
    """Test pslist output parsing"""
    analyzer = VolatilityAnalyzer()
    
    output = '''PID  PPID  Name
1234 5678  notepad.exe
5678 1     explorer.exe'''
    
    processes = analyzer._parse_pslist_output(output)
    assert len(processes) == 2
    assert processes[0]['pid'] == '1234'
    assert processes[0]['name'] == 'notepad.exe'

def test_parse_netstat_output():
    """Test netstat output parsing"""
    analyzer = VolatilityAnalyzer()
    
    output = '''TCP  127.0.0.1:1234  192.168.1.100:4444  ESTABLISHED
UDP  0.0.0.0:53  0.0.0.0:*  LISTENING'''
    
    connections = analyzer._parse_netstat_output(output)
    assert len(connections) == 2
    assert connections[0]['protocol'] == 'TCP'
    assert connections[0]['local'] == '127.0.0.1:1234'

def test_analyze_memory_with_volatility_convenience():
    """Test convenience function for memory analysis"""
    with tempfile.NamedTemporaryFile(suffix='.dmp') as f:
        events = analyze_memory_with_volatility(f.name)
        assert isinstance(events, list)
