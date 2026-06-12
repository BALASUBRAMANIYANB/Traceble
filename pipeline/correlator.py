import pandas as pd
import json, os, glob
from dotenv import load_dotenv
load_dotenv()

PARSED = os.getenv('PARSED_OUTPUT', 'data/parsed/')

def load_all_events() -> pd.DataFrame:
    all_events = []
    for fpath in glob.glob(os.path.join(PARSED, '*.json')):
        with open(fpath) as f:
            events = json.load(f)
            all_events.extend(events)
    if not all_events:
        return pd.DataFrame()
    df = pd.DataFrame(all_events)
    if 'timestamp' in df.columns:
        df = df[df['timestamp'] != 'unknown']
        df = df[df['timestamp'] != 'at_collection']
        try:
            df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
            df = df.dropna(subset=['timestamp'])
            df = df.sort_values('timestamp').reset_index(drop=True)
            # convert back to iso format string for saving/json serialization
            df['timestamp'] = df['timestamp'].dt.strftime('%Y-%m-%dT%H:%M:%S')
        except Exception as e:
            print(f'[Correlator] Timestamp parse warning: {e}')
    print(f'[Correlator] Unified timeline: {len(df)} events from {df.get("source", pd.Series()).nunique()} sources.')
    return df

def save_timeline(df: pd.DataFrame, path='data/parsed/timeline.json'):
    if not df.empty:
        # Convert timestamp strings back to objects if we want orient='records', date_format='iso', or just write out directly
        # I'll just write directly to handle string conversion cleanly.
        with open(path, 'w') as f:
            json.dump(df.to_dict(orient='records'), f, indent=2)
    else:
        with open(path, 'w') as f:
            f.write('[]')
    print(f'[Correlator] Timeline saved: {path}')
