import pandas as pd
from datetime import time as dt_time

SUSPICIOUS_EVENT_TYPES = [
    'login_failed','suspicious_command','suspicious_connection',
    'admin_logon','account_created','scheduled_task_created',
    'new_service_installed','audit_log_cleared','added_to_admin_group',
    'suspicious_url_visit', 'timestomp_detected', 'executable_modified'
]

MITRE_MAPPING = {
    'login_failed': 'T1110.001 (Brute Force: Password Guessing)',
    'suspicious_command': 'T1059.001 (Command and Scripting Interpreter: PowerShell)',
    'suspicious_connection': 'T1071.001 (Application Layer Protocol: Web Protocols)',
    'admin_logon': 'T1078.002 (Valid Accounts: Domain Accounts)',
    'account_created': 'T1136.001 (Create Account: Local Account)',
    'scheduled_task_created': 'T1053.005 (Scheduled Task/Job: Scheduled Task)',
    'new_service_installed': 'T1543.003 (Create or Modify System Process: Windows Service)',
    'audit_log_cleared': 'T1070.001 (Indicator Removal: Clear Windows Event Logs)',
    'added_to_admin_group': 'T1098.001 (Account Manipulation: Modify Account)',
    'suspicious_url_visit': 'T1102.002 (Web Service: Bidirectional Communication)',
    'timestomp_detected': 'T1070.006 (Indicator Removal: Timestomp)',
    'executable_modified': 'T1036.005 (Masquerading: Match Legitimate Name or Location)',
    'persistence': 'T1547.001 (Boot or Logon Autostart Execution: Registry Run Keys/Startup Folder)',
    'software_install': 'T1543.003 (Create or Modify System Process: Windows Service)',
    'user_activity': 'T1114.001 (Email Collection: Local Collection)',
    'program_execution': 'T1059.001 (Command and Scripting Interpreter: PowerShell)',
    'shell_command': 'T1059.004 (Command and Scripting Interpreter: Unix Shell)',
    'file_access': 'T1083 (File and Directory Discovery)',
    'network_in_memory': 'T1055 (Process Injection)',
    'process_in_memory': 'T1055.001 (Process Injection: Dynamic-link Library Injection)',
    'dll_in_memory': 'T1055.001 (Process Injection: Dynamic-link Library Injection)',
    'command_in_memory': 'T1059.001 (Command and Scripting Interpreter: PowerShell)',
    'suspicious_envar': 'T1114 (Email Collection)',
    'suspicious_handle': 'T1083 (File and Directory Discovery)',
    'memory_forensics': 'T1056.001 (Input Capture: Keylogging)',
    'disk_image_analysis': 'T1005 (Data from Information Repositories)',
    'file_signature_found': 'T1005 (Data from Information Repositories)',
    'evidence_pattern_found': 'T1005 (Data from Information Repositories)',
    'registry_hive_found': 'T1012 (Query Registry)',
    'event_log_found': 'T1070.001 (Indicator Removal: Clear Windows Event Logs)',
    'prefetch_found': 'T1060 (Registry Run Keys/Startup Folder)',
    'process_in_crash': 'T1053 (Scheduled Task/Job)',
    'system_crash': 'T1498 (System Shutdown/Reboot)',
    'url_in_memory': 'T1071.001 (Application Layer Protocol: Web Protocols)',
    'ip_in_memory': 'T1071 (Application Layer Protocol)',
    'sigma_rule_match': 'T1565 (Data Manipulation)',
    'volatility_unavailable': 'T1082 (System Information Discovery)',
    'profile_detection_failed': 'T1082 (System Information Discovery)',
    'volatility_error': 'T1083 (File and Directory Discovery)',
    'volatility_pslist_error': 'T1055 (Process Injection)',
    'volatility_netstat_error': 'T1040 (Network Sniffing)',
    'volatility_dlllist_error': 'T1048 (Discovery: Process Discovery)',
    'volatility_cmdline_error': 'T1059.001 (Command and Scripting Interpreter: PowerShell)',
    'volatility_envars_error': 'T1082 (System Information Discovery)',
    'volatility_handles_error': 'T1083 (File and Directory Discovery)'
}

def analyze(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return df

    df = df.copy()
    if 'severity' not in df.columns:
        df['severity'] = 'info'
    if 'flags' not in df.columns:
        df['flags'] = ''
    if 'mitre_tag' not in df.columns:
        df['mitre_tag'] = ''
    if 'event_type' not in df.columns:
        return df

    # Map MITRE tags
    df['mitre_tag'] = df['event_type'].map(MITRE_MAPPING).fillna('')
    df.loc[df['mitre_tag'] != '', 'flags'] = df['flags'].astype(str) + 'mitre_mapped '

    # Flag 1: Suspicious event types
    mask = df['event_type'].isin(SUSPICIOUS_EVENT_TYPES)
    df.loc[mask, 'severity'] = 'medium'
    df.loc[mask, 'flags'] = df['flags'].astype(str) + 'suspicious_type '

    # Flag 2: Off-hours activity (10pm – 6am)
    if 'timestamp' in df.columns:
        timestamps = pd.to_datetime(df['timestamp'], errors='coerce')
        off_hours = timestamps.dt.hour.dropna().between(0,5) | timestamps.dt.hour.dropna().between(22,23)
        # reindex off_hours to match df
        off_hours = off_hours.reindex(df.index, fill_value=False)
        df.loc[off_hours & mask, 'severity'] = 'high'
        df.loc[off_hours, 'flags'] = df['flags'].astype(str) + 'off_hours '

    # Flag 3: Audit log cleared — always critical
    cleared = df['event_type'] == 'audit_log_cleared'
    df.loc[cleared, 'severity'] = 'critical'
    df.loc[cleared, 'flags'] = df['flags'].astype(str) + 'log_tampering '

    # Flag 4: Multiple failed logins (brute force indicator)
    failed = df[df['event_type']=='login_failed']
    if len(failed) >= 5:
        df.loc[df['event_type']=='login_failed','severity'] = 'high'
        df.loc[df['event_type']=='login_failed','flags'] = df['flags'].astype(str) + 'brute_force '

    counts = df['severity'].value_counts().to_dict()
    print(f'[Analyzer] Findings: {counts}')
    return df
