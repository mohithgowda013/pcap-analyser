"""Read a pcap file with tshark and list every HTTP request with its response."""
import gzip
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter

MAC_TSHARK = "/Applications/Wireshark.app/Contents/MacOS/tshark"
TSHARK = shutil.which("tshark") or MAC_TSHARK


def values(node, name, attr="show"):
    """All values of a tshark field found inside node."""
    return [f.get(attr, "") for f in node.iter("field") if f.get("name") == name]


def first(node, name, default=""):
    found = values(node, name)
    return found[0] if found else default


def to_text(data):
    if data[:2] == b"\x1f\x8b":  # gzip-compressed body
        try:
            data = gzip.decompress(data)
        except (OSError, EOFError):
            pass
    return data.decode("utf-8", errors="replace")


def new_record(method="", url="", headers=None):
    return {"method": method, "url": url, "status": "",
            "request_headers": headers or [], "response_headers": [],
            "request_body": b"", "response_body": b""}


def read_http1(proto, frame, records):
    body = bytes.fromhex("".join(values(proto, "http.file_data", "value")))
    method = first(proto, "http.request.method")
    status = first(proto, "http.response.code")
    if method:
        headers = [h.strip() for h in values(proto, "http.request.line")]
        record = new_record(method, first(proto, "http.request.full_uri"), headers)
        record["request_body"] = body
        records[("http1", frame)] = record
    elif status:
        record = records.get(("http1", first(proto, "http.request_in")))
        if record:
            record["status"] = status
            record["response_headers"] = [h.strip() for h in values(proto, "http.response.line")]
            record["response_body"] = body


def read_http2(proto, tcp_stream, port, records, client_ports):
    for stream in proto.findall("field[@name='http2.stream']"):
        key = ("http2", tcp_stream, first(stream, "http2.streamid"))
        pairs = []
        for header in stream.iter("field"):
            if header.get("name") == "http2.header":
                pairs.append((first(header, "http2.header.name"),
                              first(header, "http2.header.value")))
        info = dict(pairs)
        lines = [f"{name}: {value}" for name, value in pairs]
        if ":method" in info:
            url = f"{info.get(':scheme', 'https')}://{info.get(':authority', '')}{info.get(':path', '')}"
            records[key] = new_record(info[":method"], url, lines)
            client_ports[key] = port
        record = records.get(key)
        if not record:
            continue
        if ":status" in info:
            record["status"] = info[":status"]
            record["response_headers"] = lines
        side = "request_body" if port == client_ports[key] else "response_body"
        record[side] += bytes.fromhex("".join(values(stream, "http2.data.data", "value")))


def analyse(pcap_path, keylog_path=None):
    """Return a list of request/response records found in the capture."""
    command = [TSHARK, "-2", "-r", pcap_path, "-R", "http or http2", "-T", "pdml"]
    if keylog_path:
        command += ["-o", f"tls.keylog_file:{keylog_path}"]
    records, client_ports = {}, {}
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(command, stdout=output, stderr=subprocess.PIPE)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.decode(errors="replace"))
        output.seek(0)
        for _, packet in ET.iterparse(output):
            if packet.tag != "packet":
                continue
            frame = first(packet, "frame.number") or first(packet, "num")
            tcp_stream = first(packet, "tcp.stream")
            port = first(packet, "tcp.srcport")
            for proto in packet.findall("proto"):
                if proto.get("name") == "http":
                    read_http1(proto, frame, records)
                elif proto.get("name") == "http2":
                    read_http2(proto, tcp_stream, port, records, client_ports)
            packet.clear()
    for record in records.values():
        record["request_body"] = to_text(record["request_body"])
        record["response_body"] = to_text(record["response_body"])
    return list(records.values())


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Usage: python analyser.py capture.pcap [keys.log]")
    found = analyse(*sys.argv[1:3])
    print(f"{len(found)} requests found\n")
    for url, count in Counter(r["url"] for r in found).most_common():
        print(f"{count:4}  {url}")
