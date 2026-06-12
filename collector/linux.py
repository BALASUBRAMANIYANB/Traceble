import os, shutil, subprocess
from collector.hasher import hash_all
from dotenv import load_dotenv
load_dotenv()

RAW = os.getenv('RAW_ARTIFACTS', 'data/raw/')

def collect_linux():
    os.makedirs(RAW, exist_ok=True)
    collected = []

    # 1. Auth logs
    for log in ['/var/log/auth.log','/var/log/secure']:
        if os.path.exists(log):
             shutil.copy2(log, RAW)
             collected.append(f'Log: {log}')

    # 2. Syslog
    for log in ['/var/log/syslog','/var/log/messages']:
        if os.path.exists(log):
             shutil.copy2(log, RAW)
             collected.append(f'Log: {log}')

    # 3. Shell history for all users
    for user_dir in os.listdir('/home'):
        for hist in ['.bash_history','.zsh_history']:
             path = f'/home/{user_dir}/{hist}'
             if os.path.exists(path):
                 shutil.copy2(path, os.path.join(RAW, f'{user_dir}_{hist}'))
                 collected.append(f'Shell history: {user_dir}')

    # 4. Network connections
    net_out = os.path.join(RAW, 'netstat.txt')
    with open(net_out, 'w') as f:
        subprocess.run(['ss','-tunap'], stdout=f, text=True)
    collected.append('Network connections')

    # 5. Recently installed packages
    pkg_out = os.path.join(RAW, 'packages.txt')
    with open(pkg_out, 'w') as f:
        try:
             subprocess.run(['dpkg','--get-selections'], stdout=f, text=True)
        except:
             subprocess.run(['rpm','-qa'], stdout=f, text=True)
    collected.append('Installed packages')

    # 6. Cron jobs
    cron_out = os.path.join(RAW, 'crontabs.txt')
    with open(cron_out, 'w') as f:
        subprocess.run(['crontab','-l'], stdout=f, text=True)
    collected.append('Cron jobs')

    hash_all(RAW)
    print(f'[TraceBack] Collected {len(collected)} artifact sources.')
    return collected
