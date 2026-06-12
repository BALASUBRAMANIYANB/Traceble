# 🔍 TraceBack - Enterprise Digital Forensics Platform

TraceBack is a comprehensive automated digital forensics incident response platform that collects, analyzes, and correlates forensic artifacts from Windows and Linux systems to reconstruct incident timelines and generate comprehensive security reports.

## 🚀 Advanced Features

### 🎯 Core Capabilities
- **Multi-Platform Support**: Works on both Windows and Linux systems
- **Automated Artifact Collection**: Gathers event logs, registry data, network connections, browser history, and more
- **Timeline Correlation**: Merges events from multiple sources into a unified timeline
- **Threat Analysis**: Identifies suspicious activities with MITRE ATT&CK mapping
- **Threat Intelligence Enrichment**: Integrates with AbuseIPDB and VirusTotal for IP/hash reputation
- **PDF Report Generation**: Creates professional incident reports with findings summaries
- **Web Dashboard**: Interactive Streamlit dashboard for investigation management
- **REST API**: FastAPI backend for programmatic access

### 🆕 Enterprise-Grade Features
- **🚨 Real-Time Monitoring & Alerting**: Live threat detection with configurable rules
- **📋 Case Management & Evidence Tracking**: Complete case lifecycle management with chain of custody
- **🔧 Automated Remediation**: Intelligent remediation recommendations and execution
- **🎯 Threat Hunting Dashboard**: Advanced threat hunting and IOC management
- **🧠 Malware Analysis Integration**: Multi-engine malware analysis (VirusTotal, Hybrid Analysis, Malware Bazaar)
- **📊 Data Retention & Archival**: Automated data lifecycle management
- **🏢 Multi-Tenant Support**: Enterprise-grade multi-organization support
- **📱 Mobile Field App**: Mobile application for field investigations

### 🔬 Advanced Forensics
- **Memory Forensics**: Windows hibernation file and crash dump analysis
- **Disk Image Support**: Analysis of .dd, .img, and .E01 forensic images
- **Sigma Rule Engine**: Community Sigma detection rules integration
- **Volatility Integration**: Advanced memory forensics with Volatility
- **Enhanced MITRE ATT&CK**: Comprehensive technique mapping with IDs

## 📋 System Requirements

- Python 3.8+
- 4GB+ RAM
- 10GB+ disk space for artifacts
- Administrative privileges (for artifact collection)

## 🛠️ Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd traceback
   ```

2. **Create virtual environment**
   ```bash
   python -m venv venv
   source venv/bin/activate  # Linux/Mac
   # or
   venv\Scripts\activate     # Windows
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables**
   ```bash
   cp .env.example .env
   # Edit .env with your API keys
   ```

## ⚙️ Configuration

Edit the `.env` file with your settings:

```env
# Threat Intelligence API Keys (optional)
ABUSEIPDB_KEY=your_abuseipdb_api_key
VIRUSTOTAL_KEY=your_virustotal_api_key

# Data Paths
DB_PATH=data/traceback.db
REPORT_OUTPUT=data/reports/
RAW_ARTIFACTS=data/raw/
PARSED_OUTPUT=data/parsed/
```

## 🚀 Quick Start

### Method 1: Startup Script (Recommended)

```bash
chmod +x startup.sh
./startup.sh
```

This will start both the API server and dashboard automatically.

### Method 2: Manual Startup

1. **Start API Server**
   ```bash
   uvicorn api.main:app --port 8000 --reload
   ```

2. **Start Dashboard** (in separate terminal)
   ```bash
   streamlit run dashboard/app.py --server.port 8501
   ```

3. **Access the Application**
   - Dashboard: http://localhost:8501
   - API Documentation: http://localhost:8000/docs

## 📖 Usage

### Web Dashboard

1. Open http://localhost:8501 in your browser
2. Click "Start Forensic Collection + Analysis" to begin an investigation
3. View results in the timeline visualization
4. Download PDF reports

### API Usage

```bash
# Health check
curl http://localhost:8000/health

# Start investigation
curl -X POST http://localhost:8000/investigate

# List investigations
curl http://localhost:8000/investigations

# Download report
curl http://localhost:8000/investigations/{case_id}/report --output report.pdf
```

## 🔍 Collected Artifacts

### Windows Systems
- **Event Logs**: Security, System, Application (EVTX format)
- **Registry**: Run keys, software installations, recent documents
- **Prefetch Files**: Program execution history
- **Network Connections**: Active connections and listening ports
- **Running Processes**: Currently executing processes
- **Scheduled Tasks**: Task scheduler configurations

### Linux Systems
- **Authentication Logs**: /var/log/auth.log, /var/log/secure
- **System Logs**: /var/log/syslog, /var/log/messages
- **Shell History**: User bash/zsh history files
- **Network Connections**: Netstat/ss output
- **Package Information**: Installed packages (dpkg/rpm)
- **Cron Jobs**: Scheduled task configurations

## 🧪 Testing

Run the test suite:

```bash
# Run all tests
pytest tests/ -v

# Run specific test categories
pytest tests/test_parsers.py -v
pytest tests/test_collectors.py -v
pytest tests/test_pipeline.py -v
pytest tests/test_integration.py -v
```

## 📊 Analysis Features

### Event Correlation
- **Timeline Unification**: Merges events from all sources into chronological order
- **Duplicate Detection**: Identifies and consolidates duplicate events
- **Temporal Analysis**: Detects patterns and sequences of activities

### Threat Detection
- **Suspicious Event Types**: Failed logins, audit log clearing, privilege escalation
- **Off-Hours Activity**: Detects activity during unusual times (10 PM - 6 AM)
- **MITRE ATT&CK Mapping**: Maps events to MITRE techniques
- **Severity Scoring**: Assigns severity levels (info, medium, high, critical)

### Threat Intelligence
- **IP Reputation**: Checks foreign IPs against AbuseIPDB
- **Hash Analysis**: Submits file hashes to VirusTotal
- **Malicious Indicators**: Flags known malicious infrastructure

## 📋 Report Contents

Generated PDF reports include:

- **Executive Summary**: Key findings and statistics
- **Timeline Overview**: Chronological event visualization
- **Critical Findings**: High-priority security events
- **Detailed Events**: Complete event listings with context
- **Threat Intelligence**: Enrichment data from external sources
- **Recommendations**: Security improvement suggestions

## 🔧 API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/health` | Health check and system info |
| POST | `/investigate` | Start new investigation |
| GET | `/investigations` | List all investigations |
| GET | `/investigations/{case_id}` | Get investigation details |
| GET | `/investigations/{case_id}/report` | Download PDF report |

## 🏗️ Architecture

```
TraceBack/
├── api/                 # FastAPI backend
│   ├── main.py         # API endpoints
│   ├── db.py           # Database operations
│   └── schemas.py      # Data models
├── collector/          # Artifact collection
│   ├── windows.py      # Windows collector
│   ├── linux.py        # Linux collector
│   └── hasher.py       # File hashing
├── parsers/            # Artifact parsing
│   ├── evtx_parser.py  # Windows event logs
│   ├── registry_parser.py # Registry analysis
│   ├── prefetch_parser.py # Prefetch files
│   ├── network_parser.py # Network connections
│   ├── browser_parser.py  # Browser history
│   ├── fs_parser.py    # File system analysis
│   └── linux_log_parser.py # Linux logs
├── pipeline/           # Analysis pipeline
│   ├── correlator.py   # Event correlation
│   ├── analyzer.py     # Threat analysis
│   └── enricher.py     # Threat intelligence
├── report/             # Report generation
│   └── generator.py    # PDF report creation
├── dashboard/          # Web interface
│   └── app.py         # Streamlit dashboard
└── tests/             # Test suite
```

## 🔒 Security Considerations

- **Privilege Requirements**: Requires administrative access for artifact collection
- **Data Sensitivity**: Collected artifacts may contain sensitive information
- **Network Security**: API keys should be kept secure
- **Storage**: Ensure adequate disk space for collected artifacts

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Run the test suite
6. Submit a pull request

## 📝 License

This project is licensed under the MIT License - see the LICENSE file for details.

## ⚠️ Disclaimer

**WARNING**: Only perform forensic analysis on systems you own or have explicit authorization to analyze. The authors are not responsible for misuse of this tool.

## 🆘 Support

For issues and questions:
- Create an issue on GitHub
- Check the test cases for usage examples
- Review the API documentation at http://localhost:8000/docs

## 🏆 Acknowledgments

- **python-evtx**: Windows Event Log parsing
- **regipy**: Windows Registry analysis
- **browser-history**: Browser artifact extraction
- **ReportLab**: PDF generation
- **FastAPI**: API framework
- **Streamlit**: Dashboard framework
