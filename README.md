# PCAP Analyser

Upload a packet capture and see the URLs called, how often, and each request and response (headers and bodies). Numeric IDs are grouped, and unencrypted traffic is flagged.

## Run (macOS)

Needs Python 3 and Wireshark (for tshark).

```bash
git clone https://github.com/mohithgowda013/pcap-analyser.git
cd pcap-analyser
python3 -m venv .venv && source .venv/bin/activate
pip install streamlit pandas
streamlit run app.py
```

## HTTPS

Quit Chrome, then start it with key logging in a separate, empty profile:

```bash
SSLKEYLOGFILE="$HOME/keys.log" "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --user-data-dir=/tmp/pcap-demo --disable-quic
```

Capture in Wireshark while browsing, then upload the capture and `keys.log`.

**Note:** captures and key logs can contain passwords and cookies. Don't share them.
## Limitations
- HTTP/3 (QUIC) is not supported.
- Brotli or zstd compressed HTTP/2 bodies are not decoded.
- Bodies are shown as text, up to 5000 characters.
