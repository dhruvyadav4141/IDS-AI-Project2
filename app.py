import time
import pandas as pd
import streamlit as st
from ids.monitor import get_active_connections
from ids.detector import AnomalyDetector
from train import train_and_save
from predict import predict_activity

st.set_page_config(
    page_title="AI IDS Dashboard",
    page_icon="🛡️",
    layout="wide",
)

# Subtle dark styling
st.markdown(
    """
    <style>
      .stMetric {
        background-color: #111827;
        border: 1px solid #1f2937;
        padding: 14px;
        border-radius: 10px;
      }
      .block-container { padding-top: 1.5rem; }
    </style>
    """,
    unsafe_allow_html=True,
)

# Initialize session state
if "history" not in st.session_state:
    st.session_state.history = []
if "detector" not in st.session_state:
    st.session_state.detector = AnomalyDetector()

# Sidebar
with st.sidebar:
    st.title("🛡️ AI IDS Control")
    st.caption("Network Intrusion Detection System")
    st.divider()

    contamination = st.slider("Anomaly Sensitivity (contamination)", 0.02, 0.25, 0.08, 0.01)
    if st.button("🚀 Train / Retrain AI Model", use_container_width=True):
        with st.spinner("Training Isolation Forest model..."):
            result = train_and_save(contamination=contamination)
            st.session_state.detector.load_model()
        st.success(
            f"Model trained! Samples: {result['samples']} | Flagged: {result['flagged_anomalies']}"
        )

    st.divider()
    model_status = "Loaded (AI Model)" if st.session_state.detector.model is not None else "Fallback Rules"
    st.info(f"**Active Engine:** {model_status}")
    if st.button("🧹 Clear Scan History", use_container_width=True):
        st.session_state.history = []
        st.rerun()

# Header
st.title("AI-Based Intrusion Detection System")
st.write("Real-time network connection monitoring, anomaly detection, and model management.")

tab1, tab2, tab3 = st.tabs(["📡 Live Monitor", "🔍 Manual Prediction", "📊 Analytics & Alerts"])

with tab1:
    col_a, col_b = st.columns([1, 4])
    with col_a:
        scan_now = st.button("🔄 Scan Network Now", type="primary", use_container_width=True)
    with col_b:
        conn_limit = st.slider("Max connections per scan", 5, 50, 15, label_visibility="collapsed")

    if scan_now or not st.session_state.history:
        conns = get_active_connections(limit=conn_limit)
        detector = st.session_state.detector
        for c in conns:
            res = detector.detect(c)
            c["prediction"] = res["label"]
            c["risk_score"] = res["score"]
            st.session_state.history.insert(0, c)
        st.session_state.history = st.session_state.history[:200]

    df = pd.DataFrame(st.session_state.history)
    if not df.empty:
        total = len(df)
        anomalies = int((df["prediction"] == "Anomaly").sum())
        normal = total - anomalies
        avg_risk = float(df["risk_score"].mean())

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Total Scanned", total)
        m2.metric("Normal Traffic", normal)
        m3.metric("Anomalies Detected", anomalies, delta=f"{(anomalies/total)*100:.1f}%")
        m4.metric("Avg Risk Score", f"{avg_risk:.2f}")

        st.subheader("Recent Connections")
        st.dataframe(
            df[["timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "bytes", "packets", "duration", "risk_score", "prediction"]],
            use_container_width=True,
            hide_index=True,
        )

with tab2:
    st.subheader("Test Custom Network Activity")
    with st.form("predict_form"):
        c1, c2, c3 = st.columns(3)
        src_port = c1.number_input("Source Port", 1, 65535, 51234)
        dst_port = c2.number_input("Destination Port", 1, 65535, 443)
        protocol = c3.selectbox("Protocol", ["TCP", "UDP"])

        c4, c5, c6 = st.columns(3)
        byte_count = c4.number_input("Bytes Transferred", 0, 10000000, 4500)
        packets = c5.number_input("Packets", 0, 100000, 40)
        duration = c6.number_input("Duration (sec)", 0.0, 3600.0, 3.5)

        submitted = st.form_submit_button("Run Prediction", type="primary")

    if submitted:
        payload = {
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "bytes": byte_count,
            "packets": packets,
            "duration": duration,
        }
        res = predict_activity(payload)
        if res["anomaly"]:
            st.error(f"🚨 **ANOMALY DETECTED** — Risk Score: `{res['score']}`")
        else:
            st.success(f"✅ **NORMAL TRAFFIC** — Risk Score: `{res['score']}`")

with tab3:
    df = pd.DataFrame(st.session_state.history)
    if not df.empty:
        st.subheader("Traffic Distribution")
        col1, col2 = st.columns(2)
        with col1:
            st.bar_chart(df["prediction"].value_counts())
        with col2:
            st.line_chart(df["risk_score"].head(50).reset_index(drop=True))

        st.subheader("High-Risk Alerts")
        alerts_df = df[df["prediction"] == "Anomaly"]
        if not alerts_df.empty:
            st.dataframe(alerts_df, use_container_width=True, hide_index=True)
            st.download_button(
                "⬇️ Download Alerts CSV",
                data=alerts_df.to_csv(index=False),
                file_name="ids_alerts.csv",
                mime="text/csv",
            )
        else:
            st.success("No anomalies recorded yet.")
    else:
        st.info("Run a scan in the Live Monitor tab to view analytics.")
