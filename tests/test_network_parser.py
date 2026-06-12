from parsers.network_parser import parse_netstat
import os

def test_parse_netstat_detects_suspicious_port(tmp_path):
    test_file = tmp_path / "test_netstat.txt"
    test_file.write_text('TCP  192.168.1.5:50234  10.0.0.1:4444  ESTABLISHED  1234\n')
    
    events = parse_netstat(str(test_file))
    assert len(events) > 0
    assert events[0]['event_type'] == 'suspicious_connection'
