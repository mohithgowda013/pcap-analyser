import os
import re
import tempfile

import pandas as pd
import streamlit as st

from analyser import analyse

SECRET = re.compile(r"[?&](password|passwd|token|api_?key|secret)=", re.I)


def group(url):
    """Treat /users/1 and /users/2 as the same endpoint."""
    path = url.split("?")[0]
    return re.sub(r"/(\d+|[0-9a-f]{8}-[0-9a-f-]{27})(?=/|$)", "/{id}", path)


def risks(r):
    found = []
    plain = r["url"].startswith("http://")
    if plain:
        found.append("Sent over unencrypted HTTP")
    if SECRET.search(r["url"]):
        found.append("Secret in the URL")
    names = [h.split(": ")[0].lower() for h in r["request_headers"]]
    if plain and ("authorization" in names or "cookie" in names):
        found.append("Login data sent unencrypted")
    return found


st.set_page_config(page_title="PCAP Analyser", layout="wide")
st.title("PCAP Analyser")
capture = st.file_uploader("Capture file", type=["pcap", "pcapng"])
keys = st.file_uploader("TLS key log (optional, for HTTPS)", type=["log", "txt"])

if capture:
    with tempfile.TemporaryDirectory() as folder:
        pcap_path = os.path.join(folder, "capture.pcap")
        with open(pcap_path, "wb") as f:
            f.write(capture.getvalue())
        key_path = None
        if keys:
            key_path = os.path.join(folder, "keys.log")
            with open(key_path, "wb") as f:
                f.write(keys.getvalue())
        try:
            records = analyse(pcap_path, key_path)
        except Exception as error:
            st.error(f"Could not read the capture: {error}")
            st.stop()

    if not records:
        st.warning("No HTTP requests found. For HTTPS, upload the matching key log.")
        st.stop()

    st.subheader(f"{len(records)} requests")
    counts = pd.Series([group(r["url"]) for r in records]).value_counts()
    st.dataframe(counts.rename_axis("URL").reset_index(name="Calls"), hide_index=True)

    search = st.text_input("Search URLs")
    shown = [r for r in records if search.lower() in r["url"].lower()]
    if shown:
        i = st.selectbox(
            "Open a request", range(len(shown)),
            format_func=lambda i: f"{i + 1}. {shown[i]['method']} {shown[i]['url']} {shown[i]['status']}")
        record = shown[i]
        for warning in risks(record):
            st.warning(warning)
        for column, side in zip(st.columns(2), ["request", "response"]):
            with column:
                st.subheader(side.title())
                st.caption("Headers")
                st.code("\n".join(record[f"{side}_headers"]) or "(none)", language=None)
                st.caption("Body")
                st.code(record[f"{side}_body"][:5000] or "(empty)", language=None)
