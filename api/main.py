from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from collector.windows import collect_windows
from collector.linux import collect_linux
from parsers.evtx_parser import parse_evtx
from parsers.linux_log_parser import parse_auth_log, parse_bash_history
from parsers.network_parser import parse_netstat
from parsers.browser_parser import parse_browser
from parsers.fs_parser import parse_fs
from parsers.prefetch_parser import parse_prefetch
from parsers.registry_parser import parse_registry, parse_registry_hive
from parsers.memory_parser import analyze_memory_artifacts
from parsers.disk_image_parser import parse_disk_image
from parsers.volatility_parser import analyze_memory_with_volatility
from pipeline.correlator import load_all_events, save_timeline
from pipeline.analyzer import analyze
from pipeline.enricher import enrich_timeline
from pipeline.sigma_engine import SigmaRuleEngine
from report.generator import generate_report
from api.db import init_db, save_investigation, get_investigations, get_investigation
import platform, uuid, json, os, pandas as pd

app = FastAPI(title='TraceBack API', version='1.0.0')

@app.on_event('startup')
def startup(): init_db()

@app.get('/health')
def health(): return {'status':'ok','service':'TraceBack','platform':platform.system()}

@app.post('/investigate')
def investigate():
    case_id = str(uuid.uuid4())[:8].upper()
    system  = platform.system()
    # 1. Collect
    if system == 'Windows': collect_windows()
    else: collect_linux()
    
    # 2. Parse (simplified — extend with all parsers)
    events = []
    # If using network_parser:
    netstat_path = 'data/raw/netstat.txt'
    if os.path.exists(netstat_path):
        events += parse_netstat(netstat_path)
        
    evtx_dir = 'data/raw/evtx'
    if os.path.exists(evtx_dir):
        events += parse_evtx(evtx_dir)
        
    # Linux logs if they exist
    auth_log = 'data/raw/auth.log'
    if os.path.exists(auth_log):
        events += parse_auth_log(auth_log)
        
    # Browser history parser
    events += parse_browser()
    
    # File system parser
    fs_path = 'data/raw/prefetch' if os.path.exists('data/raw/prefetch') else '.'
    events += parse_fs('C:\\' if system == 'Windows' else '/')
    
    # Prefetch parser
    prefetch_path = 'data/raw/prefetch'
    if os.path.exists(prefetch_path):
        events += parse_prefetch(prefetch_path)
    
    # Registry parser
    events += parse_registry('dummy_path')  # Live registry analysis
    
    # Registry hive files
    for root, dirs, files in os.walk('data/raw'):
        for file in files:
            if file.endswith('.reg') or file.endswith('.hive'):
                events += parse_registry_hive(os.path.join(root, file))
    
    # Memory forensics
    memory_dir = 'data/raw/memory'
    if os.path.exists(memory_dir):
        events += analyze_memory_artifacts(memory_dir)
    
    # Disk image analysis
    for root, dirs, files in os.walk('data/raw'):
        for file in files:
            if file.endswith('.dd') or file.endswith('.img') or file.endswith('.E01'):
                events += parse_disk_image(os.path.join(root, file))
    
    # Volatility memory analysis
    for root, dirs, files in os.walk('data/raw'):
        for file in files:
            if file.endswith('.dmp') or file.endswith('.mem') or file == 'hiberfil.sys':
                events += analyze_memory_with_volatility(os.path.join(root, file))
    
    # 3. Save parsed events
    os.makedirs('data/parsed', exist_ok=True)
    with open(f'data/parsed/events_{case_id}.json','w') as f:
        json.dump(events, f, indent=2)
        
    # 4. Correlate + Analyze
    df = load_all_events()
    if df.empty:
        # Create a basic dataframe from the parsed events instead of returning error if load_all_events didn't pick it up properly
        if events:
            df = pd.DataFrame(events)
        else:
            raise HTTPException(400,'No events parsed.')
    df = analyze(df)
    
    # 5. Apply Sigma rule engine
    sigma_engine = SigmaRuleEngine()
    df = sigma_engine.analyze_timeline(df)
    
    # Save the analyzed timeline specifically for this case ID so multiple investigations don't overwrite
    # Changing the save path to be case specific
    timeline_path = f'data/parsed/timeline_{case_id}.json'
    save_timeline(df, path=timeline_path)
    
    # 6. Enrich
    enriched = enrich_timeline(df)
    df_enriched = pd.DataFrame(enriched)
    
    # Update timeline file with enriched data
    save_timeline(df_enriched, path=timeline_path)
    
    # 7. Generate report
    report_path = generate_report(df_enriched, case_id)
    
    # 8. Save to DB
    counts = df_enriched['severity'].value_counts().to_dict() if 'severity' in df_enriched else {}
    save_investigation(case_id, len(df_enriched), counts, report_path)
    return {'case_id':case_id,'total_events':len(df_enriched),'severity_counts':counts,'report':report_path}

@app.get('/investigations')
def list_investigations(): return get_investigations()

@app.get('/investigations/{case_id}/report')
def download_report(case_id: str):
    inv = get_investigation(case_id)
    if not inv: raise HTTPException(404, 'Case not found')
    if not os.path.exists(inv['report_path']):
         raise HTTPException(404, 'Report file not found on disk')
    return FileResponse(inv['report_path'], media_type='application/pdf', filename=f'TraceBack_{case_id}.pdf')

@app.get('/investigations/{case_id}')
def get_investigation_details(case_id: str):
    inv = get_investigation(case_id)
    
    timeline_path = f'data/parsed/timeline_{case_id}.json'
    if os.path.exists(timeline_path):
         with open(timeline_path, 'r') as f:
             inv['events'] = json.load(f)
             
    if not inv: raise HTTPException(404, 'Case not found')
    return inv
