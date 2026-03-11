"""
SATAE – Synaptic Adaptive Threat Analysis Engine
Full-stack Streamlit application for behavioral AI detection and malware analysis.
"""
import json

import streamlit as st
import numpy as np
import matplotlib.pyplot as plt
from utils.mouse_features import (
    extract_mouse_features,
    simulate_ai_mouse,
    simulate_human_mouse
)
from utils.malware_features import extract_malware_features
from utils.hash_utils import sha256_file, md5_file
from services.behavior_service import get_behavior_service
from services.malware_service import get_malware_service
from services.scoring_service import get_scoring_service


# ─────────────────────────────────────────────
# PAGE CONFIGURATION
# ─────────────────────────────────────────────

st.set_page_config(
    page_title="SATAE – Threat Analysis Engine",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Enforce CAPTCHA lock when required
if st.session_state.get("captcha_required", False) and not st.session_state.get("captcha_passed", False):
    st.title("🔐 CAPTCHA Verification Required")
    st.warning("Automated behavior detected. Complete the CAPTCHA to continue.")
    if st.button("🔐 Verify CAPTCHA", key="captcha_verify"):
        st.session_state["captcha_passed"] = True
        st.session_state["captcha_required"] = False
        st.success("✅ Human Verified! You can now continue using the app.")
    st.stop()

# Custom styling
st.markdown("""
    <style>
    .metric-card {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        padding: 20px;
        border-radius: 10px;
        color: white;
        margin: 10px 0;
    }
    .threat-high {
        background: #ff4444;
        color: white;
        padding: 10px;
        border-radius: 5px;
    }
    .threat-low {
        background: #44ff44;
        color: black;
        padding: 10px;
        border-radius: 5px;
    }
    </style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────
# MAIN HEADER
# ─────────────────────────────────────────────

st.title("🛡️ SATAE")
st.markdown("### Synaptic Adaptive Threat Analysis Engine")

# Initialize services
behavior_service = get_behavior_service()
malware_service = get_malware_service()
scoring_service = get_scoring_service()

# Sidebar navigation
st.sidebar.title("Navigation")
menu = st.sidebar.radio(
    "Select Analysis Module",
    ["Dashboard", "Behavioral Intelligence", "Malware Analysis", "Session History"]
)

# ─────────────────────────────────────────────
# DASHBOARD
# ─────────────────────────────────────────────

if menu == "Dashboard":
    st.header("📊 Analysis Dashboard")
    
    col1, col2, col3, col4 = st.columns(4)
    
    stats = scoring_service.get_statistics()
    
    with col1:
        st.metric("Total Analyses", stats["total_analyses"])
    with col2:
        st.metric("Threats Detected", stats["malware_detected"])
    with col3:
        st.metric("Detection Rate", f"{stats['detection_rate']}%")
    with col4:
        st.metric("Avg Risk Score", f"{stats['avg_risk_score']:.1f}")
    
    st.divider()
    
    # Recent analyses chart
    if stats["total_analyses"] > 0:
        col1, col2 = st.columns(2)
        
        with col1:
            st.subheader("Risk Score Trend")
            recent = scoring_service.get_recent_analyses(20)
            risk_scores = [s["risk_score"] for s in recent]
            
            fig, ax = plt.subplots(figsize=(10, 4))
            ax.plot(risk_scores, marker='o', linewidth=2, color='#667eea')
            ax.fill_between(range(len(risk_scores)), risk_scores, alpha=0.3, color='#667eea')
            ax.set_xlabel("Analysis #")
            ax.set_ylabel("Risk Score")
            ax.grid(True, alpha=0.3)
            st.pyplot(fig)
        
        with col2:
            st.subheader("Classification Distribution")
            classifications = {}
            for s in recent:
                clf = s["classification"]
                classifications[clf] = classifications.get(clf, 0) + 1
            
            fig, ax = plt.subplots(figsize=(8, 6))
            colors = ['#44ff44', '#ff4444', '#ffaa44', '#888888']
            ax.pie(classifications.values(), labels=classifications.keys(),
                   autopct='%1.1f%%', colors=colors[:len(classifications)])
            st.pyplot(fig)

# ─────────────────────────────────────────────
# BEHAVIORAL INTELLIGENCE MODULE
# ─────────────────────────────────────────────

elif menu == "Behavioral Intelligence":
    st.header("🧠 Behavioral AI Detection")
    st.write("Analyze mouse movement patterns to detect AI bots vs human interaction.")
    
    col1, col2 = st.columns([2, 1])
    
    with col1:
        st.subheader("Analysis Configuration")
        
        analysis_mode = st.radio("Select Mode:", ["Auto Simulation", "Manual Testing"])
        
        if analysis_mode == "Auto Simulation":
            simulation_type = st.selectbox(
                "Simulation Type",
                ["Human Movement", "AI Bot Movement", "Random"]
            )
            num_points = st.slider("Sample Points", 20, 200, 100, step=10)
        else:
            st.info("ℹ️ Manual mode simulates mouse tracking with realistic variations")
            simulation_type = st.selectbox(
                "Behavior Type",
                ["Human Movement", "AI Bot Movement"]
            )
            num_points = 100
    
    # Prepare session state for manual recording
    if "mouse_data" not in st.session_state:
        st.session_state["mouse_data"] = []
    if "mouse_recording" not in st.session_state:
        st.session_state["mouse_recording"] = False

    with col2:
        st.subheader("Quick Stats")
        if analysis_mode == "Auto Simulation":
            st.metric("Sample Points", num_points)
            st.metric("Model Status", "✅ Ready")
        else:
            recorded = len(st.session_state["mouse_data"])
            st.metric("Recorded Points", recorded)
            st.metric("Recording", "✅ Active" if st.session_state["mouse_recording"] else "❌ Paused")

    st.divider()

    if analysis_mode == "Auto Simulation":
        if st.button("▶️ Start Behavioral Analysis", key="behavior_analyze"):
            with st.spinner("Analyzing behavioral patterns..."):
                # Generate appropriate mouse data
                if simulation_type == "Human Movement":
                    mouse_data = simulate_human_mouse(num_points)
                elif simulation_type == "AI Bot Movement":
                    mouse_data = simulate_ai_mouse(num_points)
                else:
                    choice = np.random.choice([0, 1])
                    mouse_data = simulate_human_mouse(num_points) if choice else simulate_ai_mouse(num_points)

                # Extract features
                features = extract_mouse_features(mouse_data)

                # Classify
                classification, confidence = behavior_service.classify_behavior(features)
                risk_score = scoring_service.calculate_risk_score(confidence, classification)

                # Log result
                scoring_service.log_analysis(
                    "behavioral",
                    f"Simulation ({simulation_type})",
                    classification,
                    confidence,
                    risk_score
                )

            # Display results
            col1, col2, col3 = st.columns(3)

            with col1:
                st.subheader("Classification")
                color = "🟢" if classification == "Human" else "🔴"
                st.markdown(f"# {color} {classification}")

            with col2:
                st.subheader("Confidence")
                st.metric("", f"{confidence*100:.1f}%")

            with col3:
                st.subheader("Risk Score")
                risk_level = scoring_service.get_risk_level(risk_score)
                risk_color = scoring_service.get_risk_color(risk_score)
                st.markdown(f"# {risk_color} {risk_score}")
                st.caption(f"Level: {risk_level}")

            st.divider()

            # Detailed metrics
            col1, col2 = st.columns(2)

            with col1:
                st.subheader("Behavioral Features")
                st.metric("Velocity Variance", f"{features[0]:.2f}")
                st.metric("Acceleration Variance", f"{features[1]:.2f}")

            with col2:
                st.subheader("Pattern Metrics")
                st.metric("Curvature", f"{features[2]:.4f}")
                st.metric("Jitter", f"{features[3]:.2f}")

            st.divider()

            # CAPTCHA challenge for suspected bots
            if classification == "AI Bot" and confidence > 0.7:
                st.warning("⚠️ Automated Pattern Detected")

                # Lock the application until the CAPTCHA is passed
                if not st.session_state.get("captcha_required", False):
                    st.session_state["captcha_required"] = True
                    st.session_state["captcha_passed"] = False
                    st.experimental_rerun()

                st.info("The app is locked until the CAPTCHA is completed.")
                if st.button("🔐 Verify CAPTCHA", key="captcha_verify"):
                    st.session_state["captcha_passed"] = True
                    st.session_state["captcha_required"] = False
                    st.success("✅ Human Verified! CAPTCHA Challenge Passed")

    else:
        col1, col2 = st.columns([2, 1])

        # Hidden fields used by JS to store/communicate mouse movement points
        if "mouse_data_json" not in st.session_state:
            st.session_state["mouse_data_json"] = "[]"
        if "mouse_recording" not in st.session_state:
            st.session_state["mouse_recording"] = False
        if "mouse_data_reset" not in st.session_state:
            st.session_state["mouse_data_reset"] = False

        # Reset mouse data on demand (handled before widget instantiation)
        if st.session_state["mouse_data_reset"]:
            st.session_state["mouse_data_json"] = "[]"
            st.session_state["mouse_data_reset"] = False

        st.text_area(
            "Mouse Data",
            value=st.session_state["mouse_data_json"],
            key="mouse_data_json",
            height=1,
            label_visibility="collapsed",
        )

        # Parent page listener: receives mouse points from the iframe and stores them in the hidden text area
        st.markdown(
            """
            <script>
            window.addEventListener('message', (event) => {
                try {
                    if (!event.data || event.data.type !== 'mouse_data') return;

                    const textarea = document.querySelector('textarea[aria-label="Mouse Data"]');
                    if (!textarea) return;

                    textarea.value = JSON.stringify(event.data.points);
                    textarea.dispatchEvent(new Event('input', { bubbles: true }));
                } catch (err) {
                    console.warn('mouse tracking listener error', err);
                }
            });
            </script>
            """,
            unsafe_allow_html=True,
        )

        with col1:
            if st.button("▶️ Start Recording", key="start_record"):
                st.session_state["mouse_recording"] = True
                st.session_state["mouse_data_reset"] = True
                st.experimental_rerun()
            if st.button("⏹️ Stop Recording", key="stop_record"):
                st.session_state["mouse_recording"] = False

            if st.session_state["mouse_recording"]:
                st.markdown("**Move your mouse inside the box below to record behavior.**")
                tracker_html = """
                <div id=\"tracker\" style=\"width:100%;height:280px;border:2px dashed #888;border-radius:12px;display:flex;align-items:center;justify-content:center;\">
                    <span style=\"font-size:14px;color:#555;\">Move your mouse here...</span>
                </div>
                <script>
                const box = document.getElementById('tracker');
                let buffer = [];
                let lastSend = Date.now();

                function sendPoints() {
                    if (buffer.length === 0) return;
                    window.parent.postMessage({ type: 'mouse_data', points: buffer }, '*');
                    buffer = [];
                }

                box.addEventListener('mousemove', (e) => {
                    const rect = box.getBoundingClientRect();
                    const x = e.clientX - rect.left;
                    const y = e.clientY - rect.top;
                    const t = performance.now() / 1000;
                    buffer.push([x, y, t]);

                    const now = Date.now();
                    if (now - lastSend > 100) {
                        sendPoints();
                        lastSend = now;
                    }
                });

                // Send remaining points before unload
                window.addEventListener('beforeunload', sendPoints);
                </script>
                """

                st.components.v1.html(tracker_html, height=320)

        with col2:
            if st.button("🔄 Reset Recording", key="reset_record"):
                st.session_state["mouse_recording"] = False
                st.session_state["mouse_data_reset"] = True
                st.experimental_rerun()

            if st.button("🧪 Analyze Movement", key="analyze_manual"):
                try:
                    mouse_data = json.loads(st.session_state.get("mouse_data_json", "[]"))
                except Exception:
                    mouse_data = []

                if len(mouse_data) < 3:
                    st.warning("Need at least 3 recorded points to analyze. Move your mouse in the box.")
                else:
                    with st.spinner("Analyzing recorded movement..."):
                        features = extract_mouse_features(mouse_data)
                        classification, confidence = behavior_service.classify_behavior(features)
                        risk_score = scoring_service.calculate_risk_score(confidence, classification)
                        scoring_service.log_analysis(
                            "behavioral",
                            "Manual Recording",
                            classification,
                            confidence,
                            risk_score,
                        )

                    # Display results
                    col1, col2, col3 = st.columns(3)

                    with col1:
                        st.subheader("Classification")
                        color = "🟢" if classification == "Human" else "🔴"
                        st.markdown(f"# {color} {classification}")

                    with col2:
                        st.subheader("Confidence")
                        st.metric("", f"{confidence*100:.1f}%")

                    with col3:
                        st.subheader("Risk Score")
                        risk_level = scoring_service.get_risk_level(risk_score)
                        risk_color = scoring_service.get_risk_color(risk_score)
                        st.markdown(f"# {risk_color} {risk_score}")
                        st.caption(f"Level: {risk_level}")

                    st.divider()

                    col1, col2 = st.columns(2)

                    with col1:
                        st.subheader("Behavioral Features")
                        st.metric("Velocity Variance", f"{features[0]:.2f}")
                        st.metric("Acceleration Variance", f"{features[1]:.2f}")

                    with col2:
                        st.subheader("Pattern Metrics")
                        st.metric("Curvature", f"{features[2]:.4f}")
                        st.metric("Jitter", f"{features[3]:.2f}")

                    st.divider()

                    if classification == "AI Bot" and confidence > 0.7:
                        st.warning("⚠️ Automated Pattern Detected")

                        if not st.session_state.get("captcha_required", False):
                            st.session_state["captcha_required"] = True
                            st.session_state["captcha_passed"] = False
                            st.experimental_rerun()

                        st.info("The app is locked until the CAPTCHA is completed.")
                        if st.button("🔐 Verify CAPTCHA", key="captcha_verify"):
                            st.session_state["captcha_passed"] = True
                            st.session_state["captcha_required"] = False
                            st.success("✅ Human Verified! CAPTCHA Challenge Passed")

                    st.divider()

                    col1, col2 = st.columns(2)

                    with col1:
                        st.subheader("Behavioral Features")
                        st.metric("Velocity Variance", f"{features[0]:.2f}")
                        st.metric("Acceleration Variance", f"{features[1]:.2f}")

                    with col2:
                        st.subheader("Pattern Metrics")
                        st.metric("Curvature", f"{features[2]:.4f}")
                        st.metric("Jitter", f"{features[3]:.2f}")

                    st.divider()

                    if classification == "AI Bot" and confidence > 0.7:
                        st.warning("⚠️ Automated Pattern Detected")

                        if not st.session_state.get("captcha_required", False):
                            st.session_state["captcha_required"] = True
                            st.session_state["captcha_passed"] = False
                            st.experimental_rerun()

                        st.info("The app is locked until the CAPTCHA is completed.")
                        if st.button("🔐 Verify CAPTCHA", key="captcha_verify"):
                            st.session_state["captcha_passed"] = True
                            st.session_state["captcha_required"] = False
                            st.success("✅ Human Verified! CAPTCHA Challenge Passed")

# ─────────────────────────────────────────────
# MALWARE ANALYSIS MODULE
# ─────────────────────────────────────────────

elif menu == "Malware Analysis":
    st.header("🔍 Malware Static Analysis")
    st.write("Upload files to analyze for malicious characteristics.")
    
    col1, col2 = st.columns([2, 1])
    
    with col1:
        uploaded_file = st.file_uploader(
            "Upload File for Analysis",
            type=["exe", "dll", "sys", "bin", "pdf", "zip", "jar"]
        )
    
    with col2:
        st.subheader("Supported Types")
        st.caption("• EXE, DLL, SYS")
        st.caption("• BIN, PDF, ZIP")
        st.caption("• JAR")
    
    if uploaded_file:
        st.divider()
        
        # Save temporary file
        temp_path = f"temp_{uploaded_file.name}"
        with open(temp_path, "wb") as f:
            f.write(uploaded_file.read())
        
        with st.spinner("Extracting features and analyzing..."):
            # Extract features
            features = extract_malware_features(temp_path)
            
            # Classify
            classification, confidence = malware_service.classify_file(features)
            risk_score = scoring_service.calculate_risk_score(confidence, classification)
            
            # Calculate hashes
            file_sha256 = sha256_file(temp_path)
            file_md5 = md5_file(temp_path)
            
            # Log result
            scoring_service.log_analysis(
                "malware",
                uploaded_file.name,
                classification,
                confidence,
                risk_score
            )
        
        # Results display
        col1, col2, col3 = st.columns(3)
        
        with col1:
            st.subheader("Classification")
            if classification == "Malicious":
                st.markdown("# 🔴 MALICIOUS")
            elif classification == "Suspicious":
                st.markdown("# 🟠 SUSPICIOUS")
            else:
                st.markdown("# 🟢 SAFE")
        
        with col2:
            st.subheader("Confidence")
            st.metric("", f"{confidence*100:.1f}%")
        
        with col3:
            st.subheader("Risk Score")
            risk_level = scoring_service.get_risk_level(risk_score)
            risk_color = scoring_service.get_risk_color(risk_score)
            st.markdown(f"# {risk_color} {risk_score}")
            st.caption(f"Level: {risk_level}")
        
        st.divider()
        
        # File information
        st.subheader("📋 File Information")
        col1, col2 = st.columns(2)
        
        with col1:
            st.text_input("Filename", uploaded_file.name, disabled=True)
            st.text_input("SHA-256", file_sha256, disabled=True, key="sha256_display")
        
        with col2:
            st.text_input("File Size", f"{uploaded_file.size:,} bytes", disabled=True)
            st.text_input("MD5", file_md5, disabled=True, key="md5_display")
        
        st.divider()
        
        # Analysis details
        st.subheader("🔬 Feature Analysis")
        col1, col2 = st.columns(2)
        
        with col1:
            st.metric("PE Entropy", f"{features[0]:.2f}")
            st.metric("Sections", f"{features[1]:.2f}")
            st.metric("Executable", f"{features[2]:.0f}")
        
        with col2:
            st.metric("Imports", f"{features[3]:.0f}")
            st.metric("File Size Norm", f"{features[4]:.2f}")
            st.metric("File Entropy", f"{features[5]:.2f}")
        
        st.divider()
        
        # Recommendations
        if classification == "Malicious":
            st.error("🚨 RECOMMENDATION: Quarantine this file immediately")
        elif classification == "Suspicious":
            st.warning("⚠️ RECOMMENDATION: Further investigation recommended")
        else:
            st.success("✅ RECOMMENDATION: File appears safe")

# ─────────────────────────────────────────────
# SESSION HISTORY
# ─────────────────────────────────────────────

elif menu == "Session History":
    st.header("📜 Analysis History")
    
    col1, col2, col3 = st.columns(3)
    
    stats = scoring_service.get_statistics()
    with col1:
        st.metric("Total Analyses", stats["total_analyses"])
    with col2:
        st.metric("Threats Detected", stats["malware_detected"])
    with col3:
        st.metric("Detection Rate", f"{stats['detection_rate']}%")
    
    st.divider()
    
    # Filter options
    col1, col2 = st.columns(2)
    with col1:
        analysis_type_filter = st.selectbox(
            "Filter by Type",
            ["All", "Behavioral", "Malware"]
        )
    with col2:
        limit = st.slider("Show Last N Analyses", 5, 100, 20)
    
    # Display history
    recent_analyses = scoring_service.get_recent_analyses(limit)
    
    if not recent_analyses:
        st.info("No analyses yet. Run an analysis to see history.")
    else:
        st.subheader("Recent Analyses")
        
        for i, analysis in enumerate(reversed(recent_analyses)):
            # Filter
            if analysis_type_filter != "All":
                if analysis_type_filter.lower() != analysis["type"].lower():
                    continue
            
            col1, col2, col3, col4, col5 = st.columns([2, 2, 2, 2, 1])
            
            with col1:
                st.caption(f"**{analysis['timestamp'][:10]}**")
                st.write(analysis['filename'])
            
            with col2:
                st.caption("Classification")
                st.write(analysis['classification'])
            
            with col3:
                st.caption("Confidence")
                st.write(f"{analysis['confidence']*100:.1f}%")
            
            with col4:
                st.caption("Risk Level")
                risk_color = scoring_service.get_risk_color(analysis['risk_score'])
                st.write(f"{risk_color} {analysis['risk_level']}")
            
            with col5:
                st.caption("Score")
                st.write(f"{analysis['risk_score']}")
            
            st.divider()

# ─────────────────────────────────────────────
# FOOTER
# ─────────────────────────────────────────────

st.sidebar.divider()
st.sidebar.info(
    """
    **SATAE v1.0**
    
    Synaptic Adaptive Threat Analysis Engine
    
    • Behavioral AI Detection
    • Malware Static Analysis
    • Risk Scoring Engine
    • Session Logging
    """
)
