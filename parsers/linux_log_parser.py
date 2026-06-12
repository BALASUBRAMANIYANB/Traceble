import re, os

def parse_auth_log(path: str) -> list:
    if not os.path.exists(path):
        return []
    events = []
    patterns = [
        (r'Accepted password for (\S+) from ([\d.]+)',  'ssh_login_success'),
        (r'Failed password for (\S+) from ([\d.]+)',    'ssh_login_failed'),
        (r'sudo:.*(COMMAND=.*)',                         'sudo_command'),
        (r'new user: name=(\S+)',                       'user_created'),
        (r'session opened for user (\S+)',              'session_opened'),
    ]
    with open(path, 'r', errors='ignore') as f:
        for line in f:
            for pattern, etype in patterns:
                if re.search(pattern, line):
                    ts_match = re.match(r'(\w+ +\d+ \d+:\d+:\d+)', line)
                    ts = ts_match.group(1) if ts_match else 'unknown'
                    events.append({
                        'timestamp':   ts,
                        'source':      os.path.basename(path),
                        'event_type':  etype,
                        'description': line.strip()[:200],
                        'raw':         {'line': line.strip()}
                    })
    return events

def parse_bash_history(path: str, username: str = 'unknown') -> list:
    if not os.path.exists(path):
        return []
    events = []
    suspicious = ['wget','curl','nc','ncat','netcat','chmod +x',
                  'python -c','bash -i','/dev/tcp','base64 -d']
    with open(path, 'r', errors='ignore') as f:
        for i, line in enumerate(f):
            cmd = line.strip()
            if not cmd: continue
            is_suspicious = any(s in cmd for s in suspicious)
            events.append({
                'timestamp':   'unknown',
                'source':      f'{username}_bash_history',
                'event_type':  'suspicious_command' if is_suspicious else 'shell_command',
                'description': f'[{username}] {cmd}',
                'raw':         {'command': cmd, 'line': i+1}
            })
    return events
