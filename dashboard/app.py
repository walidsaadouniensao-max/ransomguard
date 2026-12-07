"""Owner: C. Streamlit dashboard (day 1 skeleton: lists alerts from the API).

Run:  streamlit run dashboard/app.py
Pages to build (plan section 6, C3): Overview, Alerts, Attack timeline, Evidence.
"""
import requests
import streamlit as st

from common.config import load_config

cfg = load_config()
URL = cfg["engine"]["url"]
HEADERS = {"X-RG-Token": cfg["engine"]["token"]}

st.set_page_config(page_title="RansomGuard", layout="wide")
st.title("RansomGuard")

try:
    alerts = requests.get(f"{URL}/v1/alerts", headers=HEADERS, timeout=3).json()
    st.subheader("Alerts")
    st.dataframe(alerts)
except Exception as exc:  # engine not running yet
    st.warning(f"Engine not reachable at {URL}: {exc}")
