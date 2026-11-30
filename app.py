from datetime import datetime, timezone
from pathlib import Path
from collections import deque
import pandas as pd
import plotly.express as px
import streamlit as st

from config import CAPTURE_DIR, REPORT_DIR, LIVE_BATCH_SIZE, LIVE_HISTORY_SIZE
from capture.pcap_reader import read_pcap
from capture.live_capture import LiveCaptureManager
from analysis.packet_parser import summarize_records
from detection.detection_engine import detect, DetectionEngine
from database.db_manager import (
    initialize_database, save_alerts, save_analysis_run, get_alerts,
    get_analysis_runs, update_alert_status, clear_alerts
)
from reports.report_generator import generate_incident_report

st.set_page_config(page_title="NetSentinel IDS", page_icon="🛡️", layout="wide")
initialize_database()
st.title("🛡️ NetSentinel")
st.caption("Network Intrusion Detection & Alert System | Passive monitoring")

with st.sidebar:
    st.header("Navigation")
    page = st.radio("Module", ["Overview", "Analyze PCAP", "Live Monitoring", "Alerts & Investigation", "Reports"])
    st.caption("Monitor only networks and captures you are authorized to inspect.")

# Avoid leaving a capture running invisibly after navigating to another module.
if page != "Live Monitoring":
    background_manager = st.session_state.get("live_manager")
    if background_manager and background_manager.running:
        background_manager.stop()

def analyze(records, source):
    alerts = detect(records)
    save_alerts(alerts)
    save_analysis_run(datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
                      source, len(records), len(alerts))
    st.session_state["records"] = records
    st.session_state["run_alerts"] = alerts
    st.session_state["source"] = source
    return alerts

if page == "Overview":
    alerts = get_alerts()
    runs = get_analysis_runs()
    cols = st.columns(4)
    cols[0].metric("Stored alerts", len(alerts))
    cols[1].metric("Open alerts", sum(a["status"] == "Open" for a in alerts))
    cols[2].metric("Analysis runs", len(runs))
    cols[3].metric("Critical alerts", sum(a["severity"] == "Critical" for a in alerts))
    if alerts:
        df = pd.DataFrame(alerts)
        left, right = st.columns(2)
        left.plotly_chart(px.pie(df, names="severity", hole=.4, title="Alerts by severity"), use_container_width=True)
        counts = df["rule_id"].value_counts().rename_axis("Rule").reset_index(name="Count")
        right.plotly_chart(px.bar(counts, x="Rule", y="Count", title="Detection rules"), use_container_width=True)
        st.dataframe(df[["timestamp", "severity", "rule_id", "source_ip", "destination_ip", "status"]].head(20),
                     use_container_width=True, hide_index=True)
    else:
        st.info("No alerts yet. Analyze a PCAP or start an authorized live capture.")

elif page == "Analyze PCAP":
    st.subheader("Offline PCAP/PCAPNG analysis")
    upload = st.file_uploader("Upload capture", type=["pcap", "pcapng", "cap"])
    if upload and st.button("Analyze capture", type="primary"):
        path = CAPTURE_DIR / Path(upload.name).name
        path.write_bytes(upload.getvalue())
        with st.spinner("Parsing packets and applying detection rules..."):
            records = read_pcap(path)
            alerts = analyze(records, upload.name)
        st.success(f"Analyzed {len(records)} packets; generated {len(alerts)} alerts.")
    if "records" in st.session_state:
        records = st.session_state["records"]
        if records:
            summary = summarize_records(records)
            a, b, c = st.columns(3)
            a.metric("Packets", summary["total_packets"])
            b.metric("Bytes", f'{summary["total_bytes"]:,}')
            c.metric("Alerts in latest run", len(st.session_state.get("run_alerts", [])))
            protocol_df = pd.DataFrame(list(summary["protocol_counts"].items()), columns=["Protocol", "Packets"])
            st.plotly_chart(px.bar(protocol_df, x="Protocol", y="Packets"), use_container_width=True)
            st.dataframe(pd.DataFrame(st.session_state.get("run_alerts", [])), use_container_width=True, hide_index=True)
        else:
            st.warning("No parseable packets in this capture.")

elif page == "Live Monitoring":
    st.subheader("Continuous live monitoring")
    st.info("Capture and analysis run concurrently. Use the exact interface name reported by Scapy. Windows may require Npcap and an elevated terminal.")
    if "live_manager" not in st.session_state:
        st.session_state.live_manager = None
        st.session_state.live_detector = None
        st.session_state.live_history = deque(maxlen=LIVE_HISTORY_SIZE)
        st.session_state.live_alerts = deque(maxlen=500)

    iface = st.text_input("Network interface (blank = Scapy default)", key="live_iface")
    bpf = st.text_input("Capture filter (BPF)", value="ip or ip6", key="live_bpf")
    col1, col2, col3 = st.columns(3)
    manager = st.session_state.live_manager
    is_running = bool(manager and manager.running)
    with col1:
        if st.button("Start monitoring", type="primary", disabled=is_running):
            try:
                manager = LiveCaptureManager(iface.strip() or None, bpf.strip() or None)
                manager.start()
                st.session_state.live_manager = manager
                st.session_state.live_detector = DetectionEngine()
                st.session_state.live_history = deque(maxlen=LIVE_HISTORY_SIZE)
                st.session_state.live_alerts = deque(maxlen=500)
                st.session_state.live_start = datetime.now().astimezone().isoformat(timespec="seconds")
                st.rerun()
            except Exception as exc:
                st.error(f"Could not start capture: {exc}")
                st.caption("Verify the interface name, Npcap installation, capture permissions and BPF filter.")
    with col2:
        if st.button("Stop monitoring", disabled=not is_running):
            try:
                manager.stop()
            except Exception as exc:
                st.warning(f"Stop request returned: {exc}")
            st.rerun()
    with col3:
        if st.button("Clear live display"):
            st.session_state.live_history.clear()
            st.session_state.live_alerts.clear()
            st.rerun()

    @st.fragment(run_every="1s")
    def live_panel():
        mgr = st.session_state.get("live_manager")
        if not mgr:
            st.warning("Monitoring is stopped. Start a capture to begin.")
            return
        batch = mgr.drain(LIVE_BATCH_SIZE)
        if batch:
            st.session_state.live_history.extend(batch)
            new_alerts = st.session_state.live_detector.process(batch)
            if new_alerts:
                st.session_state.live_alerts.extendleft(new_alerts)
                save_alerts(new_alerts)
        stats = mgr.stats()
        history = list(st.session_state.live_history)
        summary = summarize_records(history)
        x1, x2, x3, x4 = st.columns(4)
        x1.metric("Capture status", "Running" if stats["running"] else "Stopped")
        x2.metric("Packets captured", f'{stats["total_seen"]:,}')
        x3.metric("Packets analysed", f'{len(history):,}')
        x4.metric("Dropped (queue full)", f'{stats["total_dropped"]:,}')
        if history:
            seconds = max(1, history[-1]["timestamp"] - history[0]["timestamp"])
            st.metric("Observed average rate", f'{len(history)/seconds:.1f} packets/sec',
                      help="Calculated over retained packet history, not an interface hardware counter.")
            pcol, acol = st.columns([1, 1])
            protocols = pd.DataFrame(list(summary["protocol_counts"].items()), columns=["Protocol", "Packets"])
            pcol.plotly_chart(px.pie(protocols, names="Protocol", values="Packets", hole=.4,
                                    title="Live protocol distribution"), use_container_width=True)
            sources = pd.DataFrame(summary["top_sources"], columns=["Source IP", "Packets"])
            if not sources.empty:
                acol.plotly_chart(px.bar(sources, x="Source IP", y="Packets", title="Top observed sources"),
                                  use_container_width=True)
        st.subheader("Live alerts")
        live_alerts = list(st.session_state.live_alerts)
        if live_alerts:
            st.dataframe(pd.DataFrame(live_alerts), use_container_width=True, hide_index=True)
        else:
            st.caption("No detection rules have fired in the retained live session.")
        st.subheader("Recent packet metadata")
        if history:
            st.dataframe(pd.DataFrame(list(reversed(history[-100:]))),
                         use_container_width=True, hide_index=True)
        if stats["errors"]:
            st.warning("Some packets could not be parsed: " + "; ".join(stats["errors"][-3:]))
        if stats["running"]:
            st.caption("Dashboard refreshes approximately once per second. Capture continues in the background.")
        elif stats["total_seen"]:
            st.success("Capture stopped. The packets already queued have been analysed as the dashboard refreshes.")

    live_panel()

elif page == "Alerts & Investigation":
    st.subheader("Alert management")
    alerts = get_alerts()
    if alerts:
        df = pd.DataFrame(alerts)
        severities = st.multiselect("Severity", ["Critical", "High", "Medium", "Low"],
                                    default=["Critical", "High", "Medium", "Low"])
        statuses = ["Open", "Investigating", "Resolved", "False Positive"]
        selected_status = st.multiselect("Status", statuses, default=statuses)
        filtered = df[df.severity.isin(severities) & df.status.isin(selected_status)]
        st.dataframe(filtered, use_container_width=True, hide_index=True)
        alert_id = st.selectbox("Alert ID", [int(x) for x in df.id])
        new_status = st.selectbox("New status", statuses)
        if st.button("Update alert"):
            update_alert_status(alert_id, new_status)
            st.success("Status updated.")
            st.rerun()
    else:
        st.info("No alerts available.")

elif page == "Reports":
    st.subheader("Incident reports")
    alerts = get_alerts()
    if alerts:
        st.write(f"{len(alerts)} stored alerts.")
        if st.button("Generate PDF report", type="primary"):
            path = REPORT_DIR / f"incident_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
            generate_incident_report(alerts, path, "NetSentinel alert database")
            st.session_state["report_path"] = str(path)
        if st.session_state.get("report_path"):
            path = Path(st.session_state["report_path"])
            st.download_button("Download PDF", path.read_bytes(), file_name=path.name, mime="application/pdf")
        st.download_button("Download CSV", pd.DataFrame(alerts).to_csv(index=False).encode(),
                           file_name="netsentinel_alerts.csv", mime="text/csv")
        if st.checkbox("I understand this permanently deletes all stored alerts") and st.button("Clear alerts"):
            clear_alerts()
            st.rerun()
    else:
        st.info("No alerts available.")
