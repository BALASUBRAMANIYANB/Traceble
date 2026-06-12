import Evtx.Evtx as evtx
import xml.etree.ElementTree as ET
import os, glob

# Key Windows Event IDs to focus on
IMPORTANT_IDS = {
    4624: 'login_success',
    4625: 'login_failed',
    4648: 'explicit_credentials_logon',
    4672: 'admin_logon',
    4720: 'account_created',
    4726: 'account_deleted',
    4732: 'added_to_admin_group',
    4698: 'scheduled_task_created',
    7045: 'new_service_installed',
    1102: 'audit_log_cleared',   # attacker covering tracks
}

def parse_evtx(evtx_dir: str) -> list:
    events = []
    for fpath in glob.glob(os.path.join(evtx_dir, '*.evtx')):
        try:
            with evtx.Evtx(fpath) as log:
                for record in log.records():
                    try:
                        xml = record.xml()
                        root = ET.fromstring(xml)
                        ns = {'e':'http://schemas.microsoft.com/win/2004/08/events/event'}
                        eid = int(root.find('.//e:EventID',ns).text)
                        ts  = root.find('.//e:TimeCreated',ns).get('SystemTime','')[:19]
                        if eid in IMPORTANT_IDS:
                            events.append({
                                'timestamp':  ts,
                                'source':     os.path.basename(fpath),
                                'event_type': IMPORTANT_IDS[eid],
                                'description':f'Event ID {eid}: {IMPORTANT_IDS[eid]}',
                                'raw':        {'event_id': eid}
                            })
                    except: pass
        except Exception as e:
            print(f'[EVTX Parser] Error reading {fpath}: {e}')
    print(f'[EVTX Parser] Extracted {len(events)} security events.')
    return events
