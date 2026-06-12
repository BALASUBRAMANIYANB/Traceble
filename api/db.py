import sqlite3, os, json
from dotenv import load_dotenv

load_dotenv()
DB_PATH = os.getenv('DB_PATH', 'data/traceback.db')

def get_db():
    os.makedirs(os.path.dirname(DB_PATH) or '.', exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.execute('''
        CREATE TABLE IF NOT EXISTS investigations (
            case_id TEXT PRIMARY KEY,
            total_events INTEGER,
            severity_counts TEXT,
            report_path TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

def save_investigation(case_id: str, total_events: int, severity_counts: dict, report_path: str):
    conn = get_db()
    conn.execute('''
        INSERT INTO investigations (case_id, total_events, severity_counts, report_path)
        VALUES (?, ?, ?, ?)
    ''', (case_id, total_events, json.dumps(severity_counts), report_path))
    conn.commit()
    conn.close()

def get_investigations() -> list:
    conn = get_db()
    cur = conn.execute('SELECT * FROM investigations ORDER BY timestamp DESC')
    rows = cur.fetchall()
    conn.close()
    result = []
    for row in rows:
        r = dict(row)
        r['severity_counts'] = json.loads(r['severity_counts']) if r['severity_counts'] else {}
        result.append(r)
    return result

def get_investigation(case_id: str) -> dict:
    conn = get_db()
    cur = conn.execute('SELECT * FROM investigations WHERE case_id = ?', (case_id,))
    row = cur.fetchone()
    conn.close()
    if not row: return None
    
    # Also load the timeline events if available
    events = []
    parsed_path = f'data/parsed/events_{case_id}.json'
    if os.path.exists(parsed_path):
        with open(parsed_path, 'r') as f:
            events = json.load(f)
            
    # Maybe the timeline was saved in data/parsed/timeline.json? 
    # Actually, main.py saves the parsed raw events to data/parsed/events_{case_id}.json 
    # But analyze() then save_timeline() saves it to data/parsed/timeline.json, which overwrites it.
    # Let's read timeline.json for now.
    timeline_path = 'data/parsed/timeline.json'
    if os.path.exists(timeline_path):
         with open(timeline_path, 'r') as f:
             events = json.load(f)
             
    r = dict(row)
    r['severity_counts'] = json.loads(r['severity_counts']) if r['severity_counts'] else {}
    r['events'] = events
    return r
