import streamlit as st
import requests, pandas as pd
import plotly.express as px
import plotly.graph_objects as go

API = 'http://localhost:8000'
st.set_page_config(page_title='TraceBack', layout='wide', page_icon='🔍')
st.title('🔍 TraceBack — Digital Forensics Dashboard')
st.caption('Automated incident timeline reconstruction & threat analysis')

# ── Health check ───────────────────────────────────
try:
    h = requests.get(f'{API}/health', timeout=3).json()
    st.success(f'API online — Platform: {h.get("platform","unknown")}')
except:
    st.error('API offline. Run: uvicorn api.main:app --port 8000')
    st.stop()

# ── Run investigation ──────────────────────────────
st.divider()
st.subheader('Run New Investigation')
if st.button('Start Forensic Collection + Analysis'):
    with st.spinner('Collecting artifacts and analyzing...'):
        try:
            r = requests.post(f'{API}/investigate', timeout=120).json()
            st.success(f'Investigation complete! Case ID: {r.get("case_id", "Unknown")}')
            st.json(r)
        except Exception as e:
            st.error(f'Error running investigation: {e}')

# ── Past investigations ────────────────────────────
st.divider()
st.subheader('Past Investigations')
try:
    cases = requests.get(f'{API}/investigations', timeout=5).json()
    if cases:
        df_cases = pd.DataFrame(cases)
        selected = st.selectbox('Select a case', df_cases['case_id'].tolist())
        if selected:
            inv = requests.get(f'{API}/investigations/{selected}', timeout=5).json()
            if inv:
                st.subheader(f'Case {selected} — Timeline')
                df = pd.DataFrame(inv.get('events',[]))
                if not df.empty and 'timestamp' in df.columns:
                    df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
                    color_map = {'critical':'#F85149','high':'#D29922',
                                 'medium':'#0077B6','info':'#57606A'}
                    fig = px.scatter(df.dropna(subset=['timestamp']),
                        x='timestamp', y='event_type', color='severity',
                        color_discrete_map=color_map,
                        hover_data=['source','description'],
                        title='Incident Timeline')
                    st.plotly_chart(fig, use_container_width=True)
                    c1,c2,c3,c4 = st.columns(4)
                    sev = df['severity'].value_counts() if 'severity' in df.columns else pd.Series()
                    c1.metric('Critical', sev.get('critical',0))
                    c2.metric('High',     sev.get('high',0))
                    c3.metric('Medium',   sev.get('medium',0))
                    c4.metric('Total',    len(df))
                    
                    if 'severity' in df.columns:
                         st.dataframe(df[['timestamp','source','event_type','severity','description']]
                             .sort_values('timestamp'), use_container_width=True)
                    else:
                         st.dataframe(df[['timestamp','source','event_type','description']]
                             .sort_values('timestamp'), use_container_width=True)
                             
                pdf_url = f'{API}/investigations/{selected}/report'
                st.markdown(f'[Download PDF Report]({pdf_url})')
except Exception as e:
    st.error(f"Could not load investigations: {e}")
