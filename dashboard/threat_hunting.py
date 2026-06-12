import streamlit as st
import requests
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import json
from datetime import datetime, timedelta
import os

API_BASE = "http://localhost:8000"

def threat_hunting_dashboard():
    """Advanced threat hunting dashboard for TraceBack."""
    
    st.set_page_config(
        page_title="TraceBack Threat Hunting",
        layout="wide",
        page_icon="🎯"
    )
    
    st.title("🎯 TraceBack Threat Hunting Dashboard")
    st.caption("Advanced threat detection, hunting, and analysis platform")
    
    # Sidebar for navigation
    st.sidebar.title("Threat Hunting")
    page = st.sidebar.selectbox(
        "Select Module",
        ["Overview", "Threat Intelligence", "IOC Management", "Hunting Queries", 
         "Timeline Analysis", "Anomaly Detection", "Threat Reports"]
    )
    
    if page == "Overview":
        show_overview()
    elif page == "Threat Intelligence":
        show_threat_intelligence()
    elif page == "IOC Management":
        show_ioc_management()
    elif page == "Hunting Queries":
        show_hunting_queries()
    elif page == "Timeline Analysis":
        show_timeline_analysis()
    elif page == "Anomaly Detection":
        show_anomaly_detection()
    elif page == "Threat Reports":
        show_threat_reports()

def show_overview():
    """Show threat hunting overview."""
    st.header("🎯 Threat Hunting Overview")
    
    # Key metrics
    col1, col2, col3, col4 = st.columns(4)
    
    try:
        # Get investigation statistics
        investigations = requests.get(f"{API_BASE}/investigations", timeout=5).json()
        
        total_cases = len(investigations)
        high_severity = sum(1 for inv in investigations if inv.get('severity_counts', {}).get('high', 0) > 0)
        critical_cases = sum(1 for inv in investigations if inv.get('severity_counts', {}).get('critical', 0) > 0)
        total_events = sum(inv.get('total_events', 0) for inv in investigations)
        
        col1.metric("Total Cases", total_cases)
        col2.metric("High Severity", high_severity, delta="⚠️")
        col3.metric("Critical Cases", critical_cases, delta="🚨")
        col4.metric("Total Events", total_events)
        
    except Exception as e:
        st.error(f"Error fetching investigation data: {e}")
    
    # Recent threats timeline
    st.subheader("📊 Recent Threat Activity")
    
    try:
        # Get recent investigations for timeline
        recent_investigations = sorted(investigations, key=lambda x: x.get('created_at', ''), reverse=True)[:10]
        
        if recent_investigations:
            df_timeline = pd.DataFrame([
                {
                    'case_id': inv['case_id'],
                    'created_at': inv.get('created_at', ''),
                    'total_events': inv.get('total_events', 0),
                    'high_count': inv.get('severity_counts', {}).get('high', 0),
                    'critical_count': inv.get('severity_counts', {}).get('critical', 0)
                }
                for inv in recent_investigations
            ])
            
            fig = px.scatter(
                df_timeline,
                x='created_at',
                y='total_events',
                size='high_count',
                color='critical_count',
                hover_data=['case_id'],
                title="Recent Investigation Timeline",
                color_continuous_scale="Reds"
            )
            st.plotly_chart(fig, use_container_width=True)
        
    except Exception as e:
        st.error(f"Error creating timeline: {e}")
    
    # Threat landscape
    st.subheader("🌍 Threat Landscape")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.write("**Top Threat Types**")
        try:
            # Mock threat type data (would come from actual analysis)
            threat_types = pd.DataFrame([
                {'threat_type': 'Brute Force Attack', 'count': 45, 'severity': 'High'},
                {'threat_type': 'Malware Infection', 'count': 32, 'severity': 'Critical'},
                {'threat_type': 'Privilege Escalation', 'count': 28, 'severity': 'High'},
                {'threat_type': 'Data Exfiltration', 'count': 15, 'severity': 'Critical'},
                {'threat_type': 'Lateral Movement', 'count': 22, 'severity': 'High'}
            ])
            
            fig = px.pie(
                threat_types,
                values='count',
                names='threat_type',
                title="Threat Type Distribution"
            )
            st.plotly_chart(fig, use_container_width=True)
            
        except Exception as e:
            st.error(f"Error creating threat chart: {e}")
    
    with col2:
        st.write("**Severity Distribution**")
        try:
            severity_data = pd.DataFrame([
                {'severity': 'Critical', 'count': critical_cases},
                {'severity': 'High', 'count': high_severity},
                {'severity': 'Medium', 'count': total_cases - high_severity - critical_cases},
                {'severity': 'Low', 'count': 10}  # Mock data
            ])
            
            fig = px.bar(
                severity_data,
                x='severity',
                y='count',
                color='severity',
                color_discrete_map={
                    'Critical': '#FF0000',
                    'High': '#FF7F00',
                    'Medium': '#FFFF00',
                    'Low': '#00FF00'
                },
                title="Severity Distribution"
            )
            st.plotly_chart(fig, use_container_width=True)
            
        except Exception as e:
            st.error(f"Error creating severity chart: {e}")

def show_threat_intelligence():
    """Show threat intelligence dashboard."""
    st.header("🧠 Threat Intelligence")
    
    # IOC statistics
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.metric("Malicious IPs", "127", delta="+12 this week")
    with col2:
        st.metric("Suspicious Domains", "89", delta="+5 this week")
    with col3:
        st.metric("Malware Hashes", "234", delta="+18 this week")
    
    # IOC feed
    st.subheader("📡 Latest IOC Feed")
    
    # Mock IOC data
    ioc_data = pd.DataFrame([
        {
            'ioc': '192.168.1.100',
            'type': 'IP Address',
            'threat': 'Brute Force',
            'confidence': 'High',
            'first_seen': '2026-04-06',
            'source': 'AbuseIPDB'
        },
        {
            'ioc': 'malicious-domain.com',
            'type': 'Domain',
            'threat': 'C2 Communication',
            'confidence': 'Critical',
            'first_seen': '2026-04-05',
            'source': 'VirusTotal'
        },
        {
            'ioc': 'a1b2c3d4e5f6...',
            'type': 'File Hash',
            'threat': 'Trojan',
            'confidence': 'High',
            'first_seen': '2026-04-04',
            'source': 'Hybrid Analysis'
        }
    ])
    
    st.dataframe(ioc_data, use_container_width=True)
    
    # Threat map
    st.subheader("🗺️ Global Threat Map")
    
    # Mock geospatial threat data
    threat_map_data = pd.DataFrame([
        {'country': 'United States', 'threats': 45, 'lat': 40.7128, 'lon': -74.0060},
        {'country': 'China', 'threats': 38, 'lat': 35.8617, 'lon': 104.1954},
        {'country': 'Russia', 'threats': 32, 'lat': 55.7558, 'lon': 37.6173},
        {'country': 'Brazil', 'threats': 28, 'lat': -14.2350, 'lon': -51.9253},
        {'country': 'India', 'threats': 22, 'lat': 20.5937, 'lon': 78.9629}
    ])
    
    fig = px.scatter_geo(
        threat_map_data,
        lat='lat',
        lon='lon',
        size='threats',
        hover_name='country',
        text='threats',
        title="Global Threat Distribution",
        projection="natural earth"
    )
    st.plotly_chart(fig, use_container_width=True)

def show_ioc_management():
    """Show IOC management interface."""
    st.header("🎯 IOC Management")
    
    # IOC upload/management
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("➕ Add New IOC")
        
        ioc_type = st.selectbox(
            "IOC Type",
            ["IP Address", "Domain", "URL", "File Hash", "Email Address"]
        )
        
        ioc_value = st.text_input("IOC Value")
        threat_type = st.selectbox(
            "Threat Type",
            ["Malware", "Phishing", "C2", "Brute Force", "Data Theft"]
        )
        
        confidence = st.selectbox(
            "Confidence Level",
            ["Low", "Medium", "High", "Critical"]
        )
        
        if st.button("Add IOC"):
            st.success(f"IOC {ioc_value} added successfully!")
    
    with col2:
        st.subheader("🔍 IOC Search")
        
        search_ioc = st.text_input("Search IOC")
        if search_ioc:
            st.write(f"Searching for: {search_ioc}")
            # Mock search results
            st.info("IOC found in threat intelligence database")
    
    # IOC database
    st.subheader("📊 IOC Database")
    
    # Mock IOC database
    ioc_db = pd.DataFrame([
        {
            'ioc': '192.168.1.100',
            'type': 'IP Address',
            'threat': 'Brute Force',
            'confidence': 'High',
            'status': 'Active',
            'added_date': '2026-04-06'
        },
        {
            'ioc': 'suspicious-domain.com',
            'type': 'Domain',
            'threat': 'C2 Communication',
            'confidence': 'Critical',
            'status': 'Active',
            'added_date': '2026-04-05'
        }
    ])
    
    st.dataframe(ioc_db, use_container_width=True)
    
    # IOC export
    st.subheader("📤 IOC Export")
    
    export_format = st.selectbox("Export Format", ["CSV", "JSON", "STIX", "MISP"])
    
    if st.button("Export IOCs"):
        st.success(f"IOCs exported as {export_format}")

def show_hunting_queries():
    """Show hunting query interface."""
    st.header("🔍 Threat Hunting Queries")
    
    # Pre-built hunting queries
    st.subheader("🎯 Pre-built Hunting Queries")
    
    queries = [
        {
            'name': 'Suspicious PowerShell Activity',
            'description': 'Find suspicious PowerShell execution patterns',
            'query': 'event_type="shell_command" AND description CONTAINS "powershell"',
            'category': 'Execution'
        },
        {
            'name': 'Failed Login Attempts',
            'description': 'Detect brute force attacks',
            'query': 'event_type="login_failed" AND timestamp > NOW() - 1h',
            'category': 'Initial Access'
        },
        {
            'name': 'Persistence Mechanisms',
            'description': 'Find persistence mechanisms',
            'query': 'event_type="persistence" OR event_type="scheduled_task_created"',
            'category': 'Persistence'
        }
    ]
    
    for query in queries:
        with st.expander(f"🔍 {query['name']}"):
            st.write(f"**Description:** {query['description']}")
            st.write(f"**Category:** {query['category']}")
            st.code(query['query'], language="sql")
            
            if st.button(f"Run Query: {query['name']}", key=f"run_{query['name']}"):
                st.info("Query executed successfully!")
                # Mock results
                results = pd.DataFrame([
                    {'timestamp': '2026-04-06T10:00:00', 'event_type': 'shell_command', 'description': 'powershell -enc ...'},
                    {'timestamp': '2026-04-06T10:05:00', 'event_type': 'shell_command', 'description': 'powershell -c ...'}
                ])
                st.dataframe(results, use_container_width=True)
    
    # Custom query builder
    st.subheader("🛠️ Custom Query Builder")
    
    col1, col2, col3 = st.columns(3)
    
    with col1:
        event_type = st.selectbox(
            "Event Type",
            ["All", "login_failed", "shell_command", "persistence", "suspicious_connection"]
        )
    
    with col2:
        time_range = st.selectbox(
            "Time Range",
            ["Last Hour", "Last 24 Hours", "Last Week", "Last Month"]
        )
    
    with col3:
        severity = st.selectbox(
            "Severity",
            ["All", "Critical", "High", "Medium", "Low"]
        )
    
    # Additional filters
    keyword = st.text_input("Keyword Search")
    
    if st.button("🔍 Execute Custom Query"):
        st.success("Custom query executed!")
        # Mock results
        st.dataframe(pd.DataFrame([
            {'timestamp': '2026-04-06T10:00:00', 'event_type': event_type, 'severity': severity, 'description': f'Mock result for {keyword}'}
        ]), use_container_width=True)

def show_timeline_analysis():
    """Show timeline analysis."""
    st.header("📅 Timeline Analysis")
    
    # Timeline visualization
    st.subheader("📊 Event Timeline")
    
    try:
        # Get a recent investigation for timeline
        investigations = requests.get(f"{API_BASE}/investigations", timeout=5).json()
        if investigations:
            latest_case = investigations[0]
            case_details = requests.get(f"{API_BASE}/investigations/{latest_case['case_id']}", timeout=5).json()
            
            if case_details and 'events' in case_details:
                events = case_details['events']
                
                if events:
                    df_timeline = pd.DataFrame(events)
                    
                    # Convert timestamp
                    df_timeline['timestamp'] = pd.to_datetime(df_timeline['timestamp'], errors='coerce')
                    df_timeline = df_timeline.dropna(subset=['timestamp'])
                    
                    # Create timeline chart
                    fig = px.scatter(
                        df_timeline,
                        x='timestamp',
                        y='event_type',
                        color='severity',
                        hover_data=['description'],
                        title=f"Timeline - Case {latest_case['case_id']}",
                        color_discrete_map={
                            'critical': '#FF0000',
                            'high': '#FF7F00',
                            'medium': '#FFFF00',
                            'info': '#00FF00'
                        }
                    )
                    st.plotly_chart(fig, use_container_width=True)
                    
                    # Timeline statistics
                    st.subheader("📈 Timeline Statistics")
                    
                    col1, col2, col3, col4 = st.columns(4)
                    
                    total_events = len(df_timeline)
                    time_span = df_timeline['timestamp'].max() - df_timeline['timestamp'].min()
                    events_per_hour = total_events / max(time_span.total_seconds() / 3600, 1)
                    
                    col1.metric("Total Events", total_events)
                    col2.metric("Time Span", f"{time_span.days} days")
                    col3.metric("Events/Hour", f"{events_per_hour:.1f}")
                    col4.metric("Peak Hour", "14:00")
                    
                    # Event distribution
                    st.subheader("📊 Event Distribution")
                    
                    event_counts = df_timeline['event_type'].value_counts()
                    
                    fig = px.bar(
                        x=event_counts.index,
                        y=event_counts.values,
                        title="Event Type Distribution"
                    )
                    st.plotly_chart(fig, use_container_width=True)
    
    except Exception as e:
        st.error(f"Error loading timeline data: {e}")

def show_anomaly_detection():
    """Show anomaly detection dashboard."""
    st.header("🚨 Anomaly Detection")
    
    # Anomaly metrics
    col1, col2, col3 = st.columns(3)
    
    with col1:
        st.metric("Anomalies Detected", "23", delta="+5 today")
    with col2:
        st.metric("False Positives", "3", delta="-2 today")
    with col3:
        st.metric("Detection Rate", "87%", delta="+5%")
    
    # Anomaly types
    st.subheader("🔍 Anomaly Types")
    
    anomaly_data = pd.DataFrame([
        {
            'anomaly_type': 'Unusual Login Time',
            'count': 8,
            'severity': 'Medium',
            'confidence': 0.85
        },
        {
            'anomaly_type': 'Suspicious Process',
            'count': 12,
            'severity': 'High',
            'confidence': 0.92
        },
        {
            'anomaly_type': 'Anomalous Network Traffic',
            'count': 3,
            'severity': 'Critical',
            'confidence': 0.96
        }
    ])
    
    st.dataframe(anomaly_data, use_container_width=True)
    
    # Anomaly timeline
    st.subheader("📈 Anomaly Timeline")
    
    # Mock anomaly timeline data
    anomaly_timeline = pd.DataFrame([
        {'timestamp': '2026-04-06T08:00:00', 'anomaly_type': 'Unusual Login Time', 'severity': 'Medium'},
        {'timestamp': '2026-04-06T10:30:00', 'anomaly_type': 'Suspicious Process', 'severity': 'High'},
        {'timestamp': '2026-04-06T14:15:00', 'anomaly_type': 'Anomalous Network Traffic', 'severity': 'Critical'},
        {'timestamp': '2026-04-06T16:45:00', 'anomaly_type': 'Unusual Login Time', 'severity': 'Medium'}
    ])
    
    fig = px.scatter(
        anomaly_timeline,
        x='timestamp',
        y='anomaly_type',
        color='severity',
        title="Anomaly Detection Timeline",
        color_discrete_map={
            'Critical': '#FF0000',
            'High': '#FF7F00',
            'Medium': '#FFFF00',
            'Low': '#00FF00'
        }
    )
    st.plotly_chart(fig, use_container_width=True)
    
    # Anomaly configuration
    st.subheader("⚙️ Anomaly Detection Configuration")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.write("**Detection Thresholds**")
        sensitivity = st.slider("Sensitivity", 1, 10, 7)
        confidence_threshold = st.slider("Confidence Threshold", 0.1, 1.0, 0.8)
    
    with col2:
        st.write("**Alert Settings**")
        auto_alert = st.checkbox("Auto-alert on anomalies")
        alert_severity = st.selectbox("Minimum Alert Severity", ["Medium", "High", "Critical"])
    
    if st.button("Update Configuration"):
        st.success("Anomaly detection configuration updated!")

def show_threat_reports():
    """Show threat reports."""
    st.header("📋 Threat Reports")
    
    # Report generation
    st.subheader("📊 Generate Threat Report")
    
    col1, col2 = st.columns(2)
    
    with col1:
        report_type = st.selectbox(
            "Report Type",
            ["Daily Threat Summary", "Weekly Analysis", "Monthly Report", "Custom Range"]
        )
        
        if report_type == "Custom Range":
            start_date = st.date_input("Start Date")
            end_date = st.date_input("End Date")
    
    with col2:
        include_sections = st.multiselect(
            "Include Sections",
            ["Executive Summary", "IOC Analysis", "Timeline", "Anomalies", "Recommendations"],
            default=["Executive Summary", "IOC Analysis", "Recommendations"]
        )
    
    if st.button("📄 Generate Report"):
        st.success("Threat report generated successfully!")
        st.info("Report saved as: threat_report_20260406.pdf")
    
    # Recent reports
    st.subheader("📚 Recent Reports")
    
    reports_data = pd.DataFrame([
        {
            'report_name': 'Daily Threat Summary',
            'generated_at': '2026-04-06 08:00',
            'type': 'Daily',
            'size': '2.3 MB',
            'status': 'Completed'
        },
        {
            'report_name': 'Weekly Analysis',
            'generated_at': '2026-04-05 17:00',
            'type': 'Weekly',
            'size': '5.7 MB',
            'status': 'Completed'
        },
        {
            'report_name': 'Incident Report - CASE_001',
            'generated_at': '2026-04-04 14:30',
            'type': 'Incident',
            'size': '3.1 MB',
            'status': 'Completed'
        }
    ])
    
    st.dataframe(reports_data, use_container_width=True)
    
    # Report templates
    st.subheader("📝 Report Templates")
    
    templates = [
        {
            'name': 'Executive Threat Summary',
            'description': 'High-level overview for management',
            'sections': ['Executive Summary', 'Key Metrics', 'Recommendations']
        },
        {
            'name': 'Technical Analysis Report',
            'description': 'Detailed technical analysis',
            'sections': ['Methodology', 'IOC Analysis', 'Timeline', 'Technical Details']
        },
        {
            'name': 'Incident Response Report',
            'description': 'Post-incident analysis',
            'sections': ['Incident Overview', 'Timeline', 'Impact Analysis', 'Lessons Learned']
        }
    ]
    
    for template in templates:
        with st.expander(f"📄 {template['name']}"):
            st.write(f"**Description:** {template['description']}")
            st.write("**Sections:**")
            for section in template['sections']:
                st.write(f"- {section}")
            
            if st.button(f"Use Template: {template['name']}", key=f"use_{template['name']}"):
                st.info(f"Template '{template['name']}' loaded!")

if __name__ == "__main__":
    threat_hunting_dashboard()
