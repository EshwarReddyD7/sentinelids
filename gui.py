"""SentinelIDS GUI — paste a network flow, see signature + anomaly alerts.

Run:  streamlit run gui.py
"""
import streamlit as st
import sys, os, random
sys.path.insert(0, os.path.dirname(__file__))
from src.engine import Engine
from src.anomaly import AnomalyModel

st.set_page_config(page_title="SentinelIDS", page_icon="🛡️", layout="wide")
st.title("SentinelIDS")
st.caption("Hybrid signature + ML intrusion detection")

@st.cache_resource
def get_engine():
    e = Engine.from_files("rules/default.yaml")
    rng = random.Random(0)
    baseline = [{"bytes": rng.randint(800, 1500), "packets": rng.randint(8, 15),
                 "dport": 443, "sport": rng.randint(40000, 60000)} for _ in range(500)]
    e.model = AnomalyModel(contamination=0.15).fit(baseline)
    return e

engine = get_engine()

with st.sidebar:
    st.header("Flow input")
    src = st.text_input("Source IP", "10.0.0.99")
    dst = st.text_input("Destination IP", "10.0.0.5")
    sport = st.number_input("Source port", 0, 65535, 54321)
    dport = st.number_input("Destination port", 0, 65535, 22)
    proto = st.selectbox("Protocol", ["TCP", "UDP"])
    flags = st.text_input("Flags", "S")
    bytes_ = st.number_input("Bytes", 0, value=40)
    packets = st.number_input("Packets", 0, value=1)
    run = st.button("Inspect flow", type="primary")

if run:
    flow = {"src": src, "dst": dst, "sport": int(sport), "dport": int(dport),
            "proto": proto, "flags": flags, "bytes": int(bytes_), "packets": int(packets)}
    alerts = list(engine.process_flow(flow))
    if not alerts:
        st.success("✅ No alerts — flow looks benign")
    else:
        st.error(f"🚨 {len(alerts)} alert(s) raised")
        for a in alerts:
            with st.container(border=True):
                cols = st.columns([2, 1, 1])
                cols[0].write(f"**{a.get('name', a['type'].title())}**")
                cols[1].write(f"`{a['severity']}`")
                cols[2].write(f"ATT&CK: `{a.get('technique') or '—'}`")
                st.json(a, expanded=False)

st.subheader("Loaded rules")
st.dataframe([{"id": r.id, "name": r.name, "proto": r.proto, "dport": r.dport,
               "technique": r.technique, "severity": r.severity} for r in engine.rules],
             hide_index=True, use_container_width=True)
