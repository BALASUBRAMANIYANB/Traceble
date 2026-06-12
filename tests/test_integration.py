import pytest
import tempfile
import os
import json
import pandas as pd
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient
from api.main import app

def test_end_to_end_investigation_workflow():
    """Test complete investigation workflow from collection to report"""
    with tempfile.TemporaryDirectory() as temp_dir:
        # Mock all environment paths
        with patch.dict(os.environ, {
            'RAW_ARTIFACTS': os.path.join(temp_dir, 'raw'),
            'PARSED_OUTPUT': os.path.join(temp_dir, 'parsed'),
            'REPORT_OUTPUT': os.path.join(temp_dir, 'reports'),
            'DB_PATH': os.path.join(temp_dir, 'test.db')
        }):
            # Create directories
            os.makedirs(os.path.join(temp_dir, 'raw'), exist_ok=True)
            os.makedirs(os.path.join(temp_dir, 'parsed'), exist_ok=True)
            os.makedirs(os.path.join(temp_dir, 'reports'), exist_ok=True)
            
            # Mock collection to avoid actual system calls
            with patch('collector.windows.collect_windows') as mock_collect:
                mock_collect.return_value = ['test_artifact']
                
                # Mock parsers to return test events
                with patch('parsers.evtx_parser.parse_evtx') as mock_evtx:
                    mock_evtx.return_value = [{
                        'timestamp': '2026-03-15T10:00:00',
                        'event_type': 'login_failed',
                        'source': 'Security.evtx',
                        'description': 'Failed login attempt',
                        'severity': 'medium'
                    }]
                    
                    with patch('parsers.network_parser.parse_netstat') as mock_netstat:
                        mock_netstat.return_value = [{
                            'timestamp': '2026-03-15T10:05:00',
                            'event_type': 'suspicious_connection',
                            'source': 'netstat',
                            'description': 'Suspicious network connection',
                            'severity': 'high',
                            'raw': {'foreign_ip': '192.168.1.100'}
                        }]
                    
                    with patch('parsers.browser_parser.parse_browser') as mock_browser:
                        mock_browser.return_value = [{
                            'timestamp': '2026-03-15T10:10:00',
                            'event_type': 'suspicious_url_visit',
                            'source': 'browser',
                            'description': 'Visit to suspicious URL',
                            'severity': 'medium'
                        }]
                    
                    with patch('parsers.fs_parser.parse_fs') as mock_fs:
                        mock_fs.return_value = [{
                            'timestamp': '2026-03-15T10:15:00',
                            'event_type': 'file_access',
                            'source': 'filesystem',
                            'description': 'Access to sensitive file',
                            'severity': 'info'
                        }]
                    
                    # Mock threat intelligence to avoid external API calls
                    with patch('pipeline.enricher.check_ip') as mock_check_ip:
                        mock_check_ip.return_value = {
                            'abuse_score': 30,
                            'country': 'US',
                            'isp': 'Test ISP',
                            'total_reports': 5,
                            'is_malicious': False
                        }
                        
                        # Create test client
                        client = TestClient(app)
                        
                        # Test health endpoint
                        response = client.get('/health')
                        assert response.status_code == 200
                        assert response.json()['status'] == 'ok'
                        
                        # Test investigation endpoint
                        response = client.post('/investigate')
                        assert response.status_code == 200
                        
                        result = response.json()
                        assert 'case_id' in result
                        assert 'total_events' in result
                        assert 'severity_counts' in result
                        assert 'report' in result
                        
                        # Verify case ID format
                        case_id = result['case_id']
                        assert len(case_id) == 8
                        assert case_id.isalnum()
                        
                        # Test investigations list endpoint
                        response = client.get('/investigations')
                        assert response.status_code == 200
                        investigations = response.json()
                        assert len(investigations) >= 1
                        assert any(inv['case_id'] == case_id for inv in investigations)
                        
                        # Test investigation details endpoint
                        response = client.get(f'/investigations/{case_id}')
                        assert response.status_code == 200
                        details = response.json()
                        assert details['case_id'] == case_id
                        assert 'events' in details
                        assert len(details['events']) > 0
                                
                                # Verify report file exists
                        report_path = result['report']
                        assert os.path.exists(report_path)
                        assert report_path.endswith('.pdf')

def test_api_error_handling():
    """Test API error handling"""
    client = TestClient(app)
    
    # Test nonexistent case
    response = client.get('/investigations/NONEXISTENT')
    assert response.status_code == 404
    
    # Test nonexistent report download
    response = client.get('/investigations/NONEXISTENT/report')
    assert response.status_code == 404

def test_data_flow_integrity():
    """Test data flow integrity through pipeline"""
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create test data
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
                'event_type': 'audit_log_cleared',
                'source': 'Security.evtx',
                'description': 'Audit log cleared',
                'severity': 'info'
            }
        ]
        
        # Write test events
        events_file = os.path.join(temp_dir, 'test_events.json')
        with open(events_file, 'w') as f:
            json.dump(test_events, f)
        
        # Test correlator
        with patch.dict(os.environ, {'PARSED_OUTPUT': temp_dir}):
            from pipeline.correlator import load_all_events, save_timeline
            df = load_all_events()
            assert not df.empty
            assert len(df) == 2
            
            # Test analyzer
            from pipeline.analyzer import analyze
            analyzed_df = analyze(df)
            assert not analyzed_df.empty
            
            # Verify severity upgrades
            critical_events = analyzed_df[analyzed_df['severity'] == 'critical']
            assert len(critical_events) == 1  # audit_log_cleared
            
            # Test timeline saving
            timeline_file = os.path.join(temp_dir, 'timeline.json')
            save_timeline(analyzed_df, timeline_file)
            assert os.path.exists(timeline_file)
            
            # Verify timeline content
            with open(timeline_file, 'r') as f:
                timeline_data = json.load(f)
            assert len(timeline_data) == 2
            assert any(e['severity'] == 'critical' for e in timeline_data)

def test_concurrent_investigations():
    """Test handling of multiple concurrent investigations"""
    with tempfile.TemporaryDirectory() as temp_dir:
        with patch.dict(os.environ, {
            'RAW_ARTIFACTS': os.path.join(temp_dir, 'raw'),
            'PARSED_OUTPUT': os.path.join(temp_dir, 'parsed'),
            'REPORT_OUTPUT': os.path.join(temp_dir, 'reports'),
            'DB_PATH': os.path.join(temp_dir, 'test.db')
        }):
            # Mock collection and parsers
            with patch('collector.windows.collect_windows') as mock_collect:
                mock_collect.return_value = ['test_artifact']
                
                with patch('parsers.evtx_parser.parse_evtx') as mock_evtx:
                    mock_evtx.return_value = [{
                        'timestamp': '2026-03-15T10:00:00',
                        'event_type': 'login_failed',
                        'source': 'Security.evtx',
                        'description': 'Failed login attempt',
                        'severity': 'medium'
                    }]
                    
                    with patch('parsers.network_parser.parse_netstat') as mock_netstat:
                        mock_netstat.return_value = []
                    with patch('parsers.browser_parser.parse_browser') as mock_browser:
                        mock_browser.return_value = []
                    with patch('parsers.fs_parser.parse_fs') as mock_fs:
                        mock_fs.return_value = []
                    
                    with patch('pipeline.enricher.check_ip') as mock_check_ip:
                        mock_check_ip.return_value = {}
                        
                        client = TestClient(app)
                        
                        # Run multiple investigations
                        case_ids = []
                        for i in range(3):
                            response = client.post('/investigate')
                            assert response.status_code == 200
                            case_ids.append(response.json()['case_id'])
                        
                        # Verify all investigations are unique
                        assert len(set(case_ids)) == 3
                        
                        # Verify all investigations are listed
                        response = client.get('/investigations')
                        assert response.status_code == 200
                        investigations = response.json()
                        assert len(investigations) >= 3
                        
                        # Verify each case can be retrieved
                        for case_id in case_ids:
                            response = client.get(f'/investigations/{case_id}')
                            assert response.status_code == 200
                            details = response.json()
                            assert details['case_id'] == case_id
