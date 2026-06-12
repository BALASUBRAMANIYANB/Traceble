"""
TraceBack Mobile Field Investigation App
A lightweight mobile application for field investigators using Streamlit.
"""

import streamlit as st
import requests
import json
import pandas as pd
from datetime import datetime
import os
from typing import Dict, List, Optional
import base64
from io import BytesIO
import plotly.express as px
import plotly.graph_objects as go

# Mobile-friendly configuration
st.set_page_config(
    page_title="TraceBack Field",
    layout="wide",
    page_icon="📱",
    initial_sidebar_state="collapsed"
)

# API Configuration
API_BASE = os.environ.get("TRACEBACK_API_URL", "http://localhost:8000")

class FieldInvestigationApp:
    """Mobile field investigation application."""
    
    def __init__(self):
        self.session_state = st.session_state
        self._init_session_state()
    
    def _init_session_state(self):
        """Initialize session state."""
        if 'authenticated' not in self.session_state:
            self.session_state.authenticated = False
        if 'current_case' not in self.session_state:
            self.session_state.current_case = None
        if 'evidence_collected' not in self.session_state:
            self.session_state.evidence_collected = []
        if 'notes' not in self.session_state:
            self.session_state.notes = []
    
    def run(self):
        """Run the mobile app."""
        # Mobile-friendly header
        st.markdown("""
        <style>
        .mobile-header {
            background: linear-gradient(90deg, #1e3c72, #2a5298);
            padding: 1rem;
            border-radius: 10px;
            color: white;
            text-align: center;
            margin-bottom: 1rem;
        }
        .mobile-card {
            background: white;
            padding: 1rem;
            border-radius: 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            margin-bottom: 1rem;
        }
        .mobile-button {
            background: #4CAF50;
            color: white;
            padding: 0.75rem 1.5rem;
            border: none;
            border-radius: 25px;
            font-weight: bold;
            width: 100%;
            margin: 0.5rem 0;
        }
        .mobile-input {
            width: 100%;
            padding: 0.75rem;
            border: 1px solid #ddd;
            border-radius: 5px;
            margin: 0.5rem 0;
        }
        </style>
        """, unsafe_allow_html=True)
        
        st.markdown('<div class="mobile-header">📱 TraceBack Field Investigation</div>', unsafe_allow_html=True)
        
        # Check authentication
        if not self.session_state.authenticated:
            self.show_login()
        else:
            self.show_main_app()
    
    def show_login(self):
        """Show login screen."""
        st.markdown('<div class="mobile-card">', unsafe_allow_html=True)
        st.subheader("🔐 Login")
        
        # Login form
        username = st.text_input("Username", key="login_username")
        password = st.text_input("Password", type="password", key="login_password")
        
        if st.button("Login", key="login_button", use_container_width=True):
            if username and password:
                # Mock authentication (in real app, would call API)
                if username == "field_agent" and password == "password123":
                    self.session_state.authenticated = True
                    st.success("Login successful!")
                    st.rerun()
                else:
                    st.error("Invalid credentials")
            else:
                st.error("Please enter username and password")
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    def show_main_app(self):
        """Show main application interface."""
        # Navigation tabs
        tab1, tab2, tab3, tab4, tab5 = st.tabs(["🏠 Home", "📋 Cases", "🔍 Collect", "📝 Notes", "⚙️ Settings"])
        
        with tab1:
            self.show_home()
        
        with tab2:
            self.show_cases()
        
        with tab3:
            self.show_collection()
        
        with tab4:
            self.show_notes()
        
        with tab5:
            self.show_settings()
    
    def show_home(self):
        """Show home dashboard."""
        st.markdown('<div class="mobile-card">', unsafe_allow_html=True)
        st.subheader("🏠 Field Dashboard")
        
        # Quick stats
        col1, col2 = st.columns(2)
        
        with col1:
            st.metric("Active Cases", "3")
            st.metric("Evidence Collected", str(len(self.session_state.evidence_collected)))
        
        with col2:
            st.metric("Notes Taken", str(len(self.session_state.notes)))
            st.metric("Battery Level", "85%")
        
        # Quick actions
        st.subheader("🚀 Quick Actions")
        
        if st.button("📸 Take Photo", use_container_width=True):
            self.session_state.camera_active = True
            st.info("Camera would open here (mobile integration)")
        
        if st.button("📍 Get Location", use_container_width=True):
            location = self.get_current_location()
            if location:
                st.success(f"Location: {location}")
                self.add_note(f"Location captured: {location}")
        
        if st.button("🎤 Record Audio Note", use_container_width=True):
            st.info("Audio recording would start here")
        
        # Recent activity
        st.subheader("📊 Recent Activity")
        
        if self.session_state.evidence_collected:
            st.write("**Recent Evidence:**")
            for evidence in self.session_state.evidence_collected[-3:]:
                st.write(f"• {evidence['type']}: {evidence['description']}")
        
        if self.session_state.notes:
            st.write("**Recent Notes:**")
            for note in self.session_state.notes[-3:]:
                st.write(f"• {note['content'][:50]}...")
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    def show_cases(self):
        """Show case management."""
        st.markdown('<div class="mobile-card">', unsafe_allow_html=True)
        st.subheader("📋 Active Cases")
        
        # Create new case
        if st.button("➕ New Case", use_container_width=True):
            self.show_new_case_form()
        
        # List active cases (mock data)
        cases = [
            {
                'case_id': 'CASE_001',
                'title': 'Corporate Security Breach',
                'status': 'Active',
                'priority': 'High',
                'created_at': '2026-04-06'
            },
            {
                'case_id': 'CASE_002',
                'title': 'Malware Investigation',
                'status': 'Active',
                'priority': 'Medium',
                'created_at': '2026-04-05'
            }
        ]
        
        for case in cases:
            with st.expander(f"🔍 {case['title']} ({case['case_id']})"):
                st.write(f"**Status:** {case['status']}")
                st.write(f"**Priority:** {case['priority']}")
                st.write(f"**Created:** {case['created_at']}")
                
                if st.button(f"Select Case: {case['case_id']}", key=f"select_{case['case_id']}"):
                    self.session_state.current_case = case
                    st.success(f"Case {case['case_id']} selected")
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    def show_new_case_form(self):
        """Show new case creation form."""
        st.subheader("➕ Create New Case")
        
        case_title = st.text_input("Case Title")
        case_description = st.text_area("Description")
        case_priority = st.selectbox("Priority", ["Low", "Medium", "High", "Critical"])
        
        if st.button("Create Case", use_container_width=True):
            if case_title and case_description:
                # Mock case creation
                new_case = {
                    'case_id': f'CASE_{datetime.now().strftime("%Y%m%d_%H%M%S")}',
                    'title': case_title,
                    'description': case_description,
                    'priority': case_priority,
                    'status': 'Active',
                    'created_at': datetime.now().strftime('%Y-%m-%d')
                }
                
                self.session_state.current_case = new_case
                st.success(f"Case {new_case['case_id']} created successfully!")
                self.add_note(f"Created new case: {case_title}")
            else:
                st.error("Please fill in all required fields")
    
    def show_collection(self):
        """Show evidence collection interface."""
        st.markdown('<div class="mobile-card">', unsafe_allow_html=True)
        st.subheader("🔍 Evidence Collection")
        
        if not self.session_state.current_case:
            st.warning("Please select a case first")
            st.markdown('</div>', unsafe_allow_html=True)
            return
        
        st.write(f"**Current Case:** {self.session_state.current_case['title']}")
        
        # Collection methods
        collection_method = st.selectbox(
            "Collection Method",
            ["Photo/Video", "Audio Recording", "File Upload", "Text Note", "Location", "System Scan"]
        )
        
        if collection_method == "Photo/Video":
            self.show_photo_collection()
        elif collection_method == "Audio Recording":
            self.show_audio_collection()
        elif collection_method == "File Upload":
            self.show_file_upload()
        elif collection_method == "Text Note":
            self.show_text_note()
        elif collection_method == "Location":
            self.show_location_collection()
        elif collection_method == "System Scan":
            self.show_system_scan()
        
        # Recently collected evidence
        if self.session_state.evidence_collected:
            st.subheader("📋 Recently Collected")
            
            for evidence in self.session_state.evidence_collected[-5:]:
                with st.expander(f"{evidence['type']}: {evidence['description']}"):
                    st.write(f"**Time:** {evidence['timestamp']}")
                    st.write(f"**Location:** {evidence.get('location', 'N/A')}")
                    st.write(f"**Size:** {evidence.get('size', 'N/A')}")
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    def show_photo_collection(self):
        """Show photo/video collection."""
        st.subheader("📸 Photo/Video Collection")
        
        # Camera controls (mock)
        if st.button("📷 Open Camera", use_container_width=True):
            st.info("Camera interface would open here")
            
            # Mock photo capture
            photo_data = {
                'type': 'Photo',
                'description': 'Crime scene photo',
                'timestamp': datetime.now().isoformat(),
                'location': self.get_current_location(),
                'size': '2.3 MB',
                'format': 'JPEG'
            }
            
            self.session_state.evidence_collected.append(photo_data)
            st.success("Photo captured successfully!")
            self.add_note(f"Captured photo: {photo_data['description']}")
        
        if st.button("🎥 Record Video", use_container_width=True):
            st.info("Video recording would start here")
    
    def show_audio_collection(self):
        """Show audio recording collection."""
        st.subheader("🎤 Audio Recording")
        
        if st.button("🎙️ Start Recording", use_container_width=True):
            st.info("Audio recording would start here")
            
            # Mock audio recording
            audio_data = {
                'type': 'Audio',
                'description': 'Witness interview',
                'timestamp': datetime.now().isoformat(),
                'location': self.get_current_location(),
                'size': '5.1 MB',
                'format': 'MP3',
                'duration': '2:45'
            }
            
            self.session_state.evidence_collected.append(audio_data)
            st.success("Audio recorded successfully!")
            self.add_note(f"Recorded audio: {audio_data['description']}")
    
    def show_file_upload(self):
        """Show file upload collection."""
        st.subheader("📁 File Upload")
        
        uploaded_file = st.file_uploader("Choose a file", type=['jpg', 'png', 'pdf', 'doc', 'docx'])
        
        if uploaded_file:
            file_data = {
                'type': 'File',
                'description': uploaded_file.name,
                'timestamp': datetime.now().isoformat(),
                'location': self.get_current_location(),
                'size': f"{uploaded_file.size / 1024:.1f} KB",
                'format': uploaded_file.type
            }
            
            self.session_state.evidence_collected.append(file_data)
            st.success(f"File {uploaded_file.name} uploaded successfully!")
            self.add_note(f"Uploaded file: {uploaded_file.name}")
    
    def show_text_note(self):
        """Show text note collection."""
        st.subheader("📝 Text Note")
        
        note_text = st.text_area("Enter your note", height=150)
        
        if st.button("💾 Save Note", use_container_width=True):
            if note_text:
                note_data = {
                    'type': 'Text Note',
                    'description': note_text[:50] + '...' if len(note_text) > 50 else note_text,
                    'timestamp': datetime.now().isoformat(),
                    'location': self.get_current_location(),
                    'size': f"{len(note_text)} characters",
                    'content': note_text
                }
                
                self.session_state.evidence_collected.append(note_data)
                st.success("Note saved successfully!")
                self.add_note(f"Text note: {note_data['description']}")
            else:
                st.error("Please enter a note")
    
    def show_location_collection(self):
        """Show location collection."""
        st.subheader("📍 Location Collection")
        
        if st.button("🗺️ Get Current Location", use_container_width=True):
            location = self.get_current_location()
            if location:
                location_data = {
                    'type': 'Location',
                    'description': 'GPS coordinates',
                    'timestamp': datetime.now().isoformat(),
                    'location': location,
                    'size': 'N/A',
                    'coordinates': location
                }
                
                self.session_state.evidence_collected.append(location_data)
                st.success(f"Location captured: {location}")
                self.add_note(f"Location captured: {location}")
            else:
                st.error("Unable to get location")
    
    def show_system_scan(self):
        """Show system scan collection."""
        st.subheader("💻 System Scan")
        
        scan_type = st.selectbox("Scan Type", ["Quick Scan", "Full Scan", "Network Scan"])
        
        if st.button("🔍 Start Scan", use_container_width=True):
            st.info(f"Starting {scan_type}...")
            
            # Mock scan results
            scan_data = {
                'type': 'System Scan',
                'description': f'{scan_type} results',
                'timestamp': datetime.now().isoformat(),
                'location': 'Local System',
                'size': 'N/A',
                'scan_type': scan_type,
                'findings': 'No threats detected'
            }
            
            self.session_state.evidence_collected.append(scan_data)
            st.success(f"{scan_type} completed successfully!")
            self.add_note(f"Completed {scan_type}: {scan_data['findings']}")
    
    def show_notes(self):
        """Show notes interface."""
        st.markdown('<div class="mobile-card">', unsafe_allow_html=True)
        st.subheader("📝 Investigation Notes")
        
        # Add new note
        note_content = st.text_area("New Note", height=100)
        note_type = st.selectbox("Note Type", ["General", "Observation", "Interview", "Evidence", "Timeline"])
        
        if st.button("➕ Add Note", use_container_width=True):
            if note_content:
                note = {
                    'content': note_content,
                    'type': note_type,
                    'timestamp': datetime.now().isoformat(),
                    'case_id': self.session_state.current_case['case_id'] if self.session_state.current_case else None
                }
                
                self.session_state.notes.append(note)
                st.success("Note added successfully!")
            else:
                st.error("Please enter a note")
        
        # Display notes
        if self.session_state.notes:
            st.subheader("📋 All Notes")
            
            for i, note in enumerate(reversed(self.session_state.notes)):
                with st.expander(f"{note['type']}: {note['content'][:50]}..."):
                    st.write(f"**Type:** {note['type']}")
                    st.write(f"**Time:** {note['timestamp']}")
                    st.write(f"**Content:** {note['content']}")
                    
                    if st.button(f"Delete Note {i}", key=f"delete_note_{i}"):
                        self.session_state.notes.pop(len(self.session_state.notes) - 1 - i)
                        st.success("Note deleted!")
                        st.rerun()
        else:
            st.info("No notes yet. Start adding notes above.")
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    def show_settings(self):
        """Show settings interface."""
        st.markdown('<div class="mobile-card">', unsafe_allow_html=True)
        st.subheader("⚙️ Settings")
        
        # Profile settings
        st.write("**👤 Profile Settings**")
        agent_name = st.text_input("Agent Name", value="Field Agent")
        badge_number = st.text_input("Badge Number", value="12345")
        
        # Connection settings
        st.write("**🌐 Connection Settings**")
        api_url = st.text_input("API URL", value=API_BASE)
        sync_enabled = st.checkbox("Enable Auto-Sync", value=True)
        
        # Notification settings
        st.write("**🔔 Notification Settings**")
        case_notifications = st.checkbox("Case Notifications", value=True)
        evidence_notifications = st.checkbox("Evidence Notifications", value=True)
        
        if st.button("💾 Save Settings", use_container_width=True):
            st.success("Settings saved successfully!")
        
        # Data management
        st.write("**💾 Data Management**")
        
        if st.button("🔄 Sync Data", use_container_width=True):
            st.info("Syncing data with server...")
            st.success("Data synced successfully!")
        
        if st.button("🗑️ Clear Local Data", use_container_width=True):
            if st.checkbox("⚠️ Confirm data deletion"):
                self.session_state.evidence_collected = []
                self.session_state.notes = []
                st.success("Local data cleared!")
        
        # About
        st.write("**ℹ️ About**")
        st.write("TraceBack Field App v1.0")
        st.write("Mobile field investigation tool")
        st.write("© 2026 TraceBack Security")
        
        st.markdown('</div>', unsafe_allow_html=True)
    
    def get_current_location(self) -> Optional[str]:
        """Get current GPS location (mock)."""
        # In real implementation, would use device GPS
        return "40.7128° N, 74.0060° W"
    
    def add_note(self, content: str):
        """Add a quick note."""
        note = {
            'content': content,
            'type': 'Quick Note',
            'timestamp': datetime.now().isoformat(),
            'case_id': self.session_state.current_case['case_id'] if self.session_state.current_case else None
        }
        
        self.session_state.notes.append(note)

# Run the app
if __name__ == "__main__":
    app = FieldInvestigationApp()
    app.run()
