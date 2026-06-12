import pandas as pd
from pipeline.analyzer import analyze

def test_audit_log_cleared_is_critical():
    df = pd.DataFrame([{
        'timestamp':'2026-03-15T03:00:00',
        'source':'Security.evtx',
        'event_type':'audit_log_cleared',
        'description':'Audit log cleared',
        'raw':{}
    }])
    result = analyze(df)
    assert result.iloc[0]['severity'] == 'critical'
