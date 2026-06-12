import os, shutil, subprocess
from collector.hasher import hash_all
from dotenv import load_dotenv
load_dotenv()

RAW = os.getenv('RAW_ARTIFACTS', 'data/raw/')

def collect_windows():
    os.makedirs(RAW, exist_ok=True)
    collected = []

    # 1. Windows Event Logs
    evtx_src = r'C:\Windows\System32\winevt\Logs'
    evtx_dst = os.path.join(RAW, 'evtx')
    os.makedirs(evtx_dst, exist_ok=True)
    for log in ['Security.evtx','System.evtx','Application.evtx']:
        src = os.path.join(evtx_src, log)
        if os.path.exists(src):
            shutil.copy2(src, evtx_dst)
            collected.append(f'EVTX: {log}')

    # 2. Prefetch files
    pf_src = r'C:\Windows\Prefetch'
    pf_dst = os.path.join(RAW, 'prefetch')
    if os.path.exists(pf_src):
        shutil.copytree(pf_src, pf_dst, dirs_exist_ok=True)
        collected.append('Prefetch directory')

    # 3. Network connections snapshot
    net_out = os.path.join(RAW, 'netstat.txt')
    with open(net_out, 'w') as f:
        subprocess.run(['netstat','-ano'], stdout=f, text=True)
    collected.append('Network connections')

    # 4. Running processes
    ps_out = os.path.join(RAW, 'processes.txt')
    with open(ps_out, 'w') as f:
        subprocess.run(['tasklist','/v'], stdout=f, text=True)
    collected.append('Running processes')

    # 5. Scheduled tasks
    sched_out = os.path.join(RAW, 'scheduled_tasks.xml')
    with open(sched_out, 'w') as f:
        subprocess.run(['schtasks','/query','/fo','XML','/v'], stdout=f, text=True)
    collected.append('Scheduled tasks')

    # Hash everything collected
    hash_all(RAW)
    print(f'[TraceBack] Collected {len(collected)} artifact sources.')
    return collected
