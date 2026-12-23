# PCAP Analyser

Upload a packet capture and see the URLs called, how often, and each request and response (headers and bodies). Numeric IDs are grouped, and unencrypted traffic is flagged.

## Run (macOS)
Needs Python 3 and Wireshark (for tshark).

    python3 -m venv .venv && source .venv/bin/activate
    pip install streamlit pandas
    streamlit run app.py

## HTTPS
Capture with a browser started with `SSLKEYLOGFILE` set, then upload that key log with the capture.

## Limitations
- HTTP/3 (QUIC) is not supported.
- Brotli or zstd compressed HTTP/2 bodies are not decoded.
- Bodies are shown as text, up to 5000 characters.
