import streamlit as st
import pandas as pd
from config import DATABASE_PATH
from dashboard import get_dashboard_data
from database import get_connection

st.set_page_config(page_title="Network Security Dashboard", layout="wide")
st.title("Network Packet Analyzer & IDS")
st.caption("Educational traffic analysis dashboard. Alerts are heuristic indicators, not proof of compromise.")

if not DATABASE_PATH.exists():
    st.info("No database found yet. Run `python main.py` and capture traffic or analyze a PCAP.")
    st.stop()

data = get_dashboard_data()
c1, c2 = st.columns(2)
c1.metric("Packets analyzed", data["total_packets"])
c2.metric("Heuristic alerts", data["total_alerts"])

st.subheader("Protocol distribution")
if data["protocols"]:
    protocol_df = pd.DataFrame(data["protocols"], columns=["Protocol", "Packets"])
    st.bar_chart(protocol_df.set_index("Protocol"))
else:
    st.info("No packets recorded yet.")

st.subheader("Top source IPs")
if data["top_talkers"]:
    st.dataframe(pd.DataFrame(data["top_talkers"], columns=["Source IP", "Packets"]), use_container_width=True)

st.subheader("Recent security alerts")
if data["recent_alerts"]:
    st.dataframe(pd.DataFrame(
        data["recent_alerts"],
        columns=["Timestamp (UTC)", "Source IP", "Alert type", "Description"]
    ), use_container_width=True)
else:
    st.success("No heuristic alerts recorded.")

st.subheader("Packet records")
with get_connection() as conn:
    packets = pd.read_sql_query("SELECT * FROM packets ORDER BY id DESC LIMIT 1000", conn)
if not packets.empty:
    st.dataframe(packets, use_container_width=True)
    st.download_button(
        "Download displayed packet records (CSV)",
        packets.to_csv(index=False).encode("utf-8"),
        file_name="packet_records.csv",
        mime="text/csv"
    )
