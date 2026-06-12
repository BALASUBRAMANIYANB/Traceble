from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Table, TableStyle, Spacer
from reportlab.lib.units import cm
import pandas as pd
from datetime import datetime
import os
from dotenv import load_dotenv
load_dotenv()

OUT = os.getenv('REPORT_OUTPUT','data/reports/')

SEVERITY_COLORS = {
    'critical': colors.HexColor('#F85149'),
    'high':     colors.HexColor('#D29922'),
    'medium':   colors.HexColor('#0077B6'),
    'info':     colors.HexColor('#57606A'),
}

def generate_report(df: pd.DataFrame, case_id: str, system_info: dict = {}) -> str:
    os.makedirs(OUT, exist_ok=True)
    out_path = os.path.join(OUT, f'TraceBack_{case_id}.pdf')
    doc = SimpleDocTemplate(out_path, pagesize=A4,
        rightMargin=2*cm, leftMargin=2*cm, topMargin=2*cm, bottomMargin=2*cm)

    styles = getSampleStyleSheet()
    story  = []

    # ── Cover ──────────────────────────────────────────
    story.append(Paragraph('<b>TraceBack</b>', styles['Title']))
    story.append(Paragraph('Digital Forensics Incident Report', styles['Heading2']))
    story.append(Spacer(1, 0.5*cm))
    story.append(Paragraph(f'Case ID: {case_id}', styles['Normal']))
    story.append(Paragraph(f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}', styles['Normal']))
    story.append(Spacer(1, 1*cm))

    # ── Executive Summary ──────────────────────────────
    counts = df['severity'].value_counts().to_dict() if 'severity' in df else {}
    story.append(Paragraph('<b>Executive Summary</b>', styles['Heading1']))
    summary_data = [
        ['Metric','Value'],
        ['Total events analyzed', str(len(df))],
        ['Critical findings', str(counts.get('critical',0))],
        ['High severity findings', str(counts.get('high',0))],
        ['Medium severity findings', str(counts.get('medium',0))],
        ['Time range', f"{df['timestamp'].min()} to {df['timestamp'].max()}" if len(df) > 0 and 'timestamp' in df else 'N/A'],
    ]
    t = Table(summary_data, colWidths=[10*cm, 7*cm])
    t.setStyle(TableStyle([
        ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#0D1117')),
        ('TEXTCOLOR',(0,0),(-1,0),colors.white),
        ('FONTNAME',(0,0),(-1,-1),'Helvetica'),
        ('GRID',(0,0),(-1,-1),0.5,colors.HexColor('#D0D7DE')),
        ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#F6F8FA')]),
    ]))
    story.append(t)
    story.append(Spacer(1, 1*cm))

    # ── Critical & High Findings ───────────────────────
    story.append(Paragraph('<b>Critical & High Severity Findings</b>', styles['Heading1']))
    if 'severity' in df:
        critical_df = df[df['severity'].isin(['critical','high'])].head(50)
    else:
        critical_df = pd.DataFrame()
        
    if not critical_df.empty:
        rows = [['Timestamp','Source','Event Type','Description','Severity']]
        for _, r in critical_df.iterrows():
            rows.append([
                str(r.get('timestamp',''))[:19],
                str(r.get('source',''))[:20],
                str(r.get('event_type',''))[:25],
                str(r.get('description',''))[:60],
                str(r.get('severity','')).upper()
            ])
        ft = Table(rows, colWidths=[3.5*cm,2.5*cm,3.5*cm,6.5*cm,2*cm])
        ft.setStyle(TableStyle([
            ('BACKGROUND',(0,0),(-1,0),colors.HexColor('#0D1117')),
            ('TEXTCOLOR',(0,0),(-1,0),colors.white),
            ('FONTSIZE',(0,0),(-1,-1),7),
            ('GRID',(0,0),(-1,-1),0.5,colors.HexColor('#D0D7DE')),
            ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#F6F8FA')]),
        ]))
        story.append(ft)
    else:
        story.append(Paragraph('No critical or high severity findings.', styles['Normal']))

    doc.build(story)
    print(f'[TraceBack] Report saved: {out_path}')
    return out_path
