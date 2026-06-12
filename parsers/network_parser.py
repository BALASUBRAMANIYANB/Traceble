import re

SUSPICIOUS_PORTS = {22,23,3389,4444,5555,6666,7777,8888,9999,1337,31337}

def parse_netstat(path: str) -> list:
    events = []
    with open(path, 'r', errors='ignore') as f:
        for line in f:
            # Match: proto  local_addr  foreign_addr  state  pid
            m = re.search(r'(TCP|UDP)\s+([\d.:]+)\s+([\d.:]+)\s*(\S*)\s*(\d+)', line, re.I)
            if m:
                proto, local, foreign, state, pid = m.groups()
                foreign_port = int(foreign.split(':')[-1]) if ':' in foreign else 0
                foreign_ip   = foreign.rsplit(':',1)[0] if ':' in foreign else foreign
                is_suspicious = foreign_port in SUSPICIOUS_PORTS or (
                    state == 'ESTABLISHED' and not foreign_ip.startswith('192.168')
                    and not foreign_ip.startswith('10.')
                    and foreign_ip not in ('0.0.0.0','127.0.0.1','::')
                )
                events.append({
                    'timestamp':   'at_collection',
                    'source':      'netstat',
                    'event_type':  'suspicious_connection' if is_suspicious else 'network_connection',
                    'description': f'{proto} {local} -> {foreign} [{state}] PID:{pid}',
                    'raw':         {'proto':proto,'local':local,'foreign':foreign,
                                    'state':state,'pid':pid,'foreign_ip':foreign_ip}
                })
    return events
