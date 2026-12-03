"""Shared HTTP parsing helpers used by both the attack tool and the defense tool.

Includes a small per-flow reassembler, because HTTP clients such as Python
`requests` often send the headers and the body in separate TCP segments.
"""

import base64
import json
import os
import time
from datetime import datetime
from urllib.parse import parse_qs, unquote_plus, urlparse

from scapy.all import IP, TCP, Raw


HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ")


def current_time() -> str:
    return datetime.now().isoformat(timespec="seconds")


def create_log_folder(log_path: str) -> None:
    folder = os.path.dirname(log_path)

    if folder:
        os.makedirs(folder, exist_ok=True)


def log_writer(log_path: str, log_queue) -> None:
    """Write events as JSON Lines: one JSON object per line."""
    create_log_folder(log_path)

    with open(log_path, "a", encoding="utf-8") as file:
        while True:
            event = log_queue.get()

            if event == "STOP":
                break

            file.write(json.dumps(event) + "\n")
            file.flush()
            log_queue.task_done()


def get_flow_key(packet) -> tuple:
    return (
        packet[IP].src,
        packet[TCP].sport,
        packet[IP].dst,
        packet[TCP].dport,
    )


def get_packet_bytes(packet) -> bytes:
    if not packet.haslayer(Raw):
        return b""

    return bytes(packet[Raw].load)


class HttpRequestAssembler:
    """Rebuilds HTTP requests that are split across several TCP segments.

    Lab-level only: it trusts Content-Length, ignores chunked encoding,
    retransmissions and out-of-order segments.
    """

    def __init__(self, timeout: float = 5.0, max_buffer: int = 65536):
        self.timeout = timeout
        self.max_buffer = max_buffer
        self.buffers = {}

    def _expire_old_flows(self, now: float) -> None:
        expired = [
            flow for flow, (_, last_seen) in self.buffers.items()
            if now - last_seen > self.timeout
        ]

        for flow in expired:
            del self.buffers[flow]

    def feed(self, flow, data: bytes) -> list:
        """Add a segment's payload; return every request that is now complete."""
        now = time.time()
        self._expire_old_flows(now)

        if not data:
            return []

        buffer, _ = self.buffers.get(flow, (b"", now))

        if not buffer and not data.startswith(HTTP_METHODS):
            return []

        buffer += data

        if len(buffer) > self.max_buffer:
            self.buffers.pop(flow, None)
            return []

        complete_requests = []

        while buffer:
            header_end = buffer.find(b"\r\n\r\n")

            if header_end == -1:
                break

            body_length = self._content_length(buffer[:header_end])
            request_end = header_end + 4 + body_length

            if len(buffer) < request_end:
                break

            complete_requests.append(
                buffer[:request_end].decode("utf-8", errors="ignore")
            )
            buffer = buffer[request_end:]

        if buffer:
            self.buffers[flow] = (buffer, now)
        else:
            self.buffers.pop(flow, None)

        return complete_requests

    @staticmethod
    def _content_length(header_bytes: bytes) -> int:
        for line in header_bytes.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")

            if name.strip().lower() == b"content-length":
                try:
                    return max(int(value.strip()), 0)
                except ValueError:
                    return 0

        return 0


def parse_http_request(payload: str):
    lines = payload.split("\r\n")

    if not lines:
        return None

    first_line = lines[0].split()

    if len(first_line) < 2:
        return None

    method = first_line[0]
    path = first_line[1]

    headers = {}
    body = ""

    if "\r\n\r\n" in payload:
        header_text, body = payload.split("\r\n\r\n", 1)
        header_lines = header_text.split("\r\n")[1:]

        for line in header_lines:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()

    return {
        "method": method,
        "path": path,
        "host": headers.get("host", "unknown"),
        "headers": headers,
        "body": body
    }


def parse_form_text(text: str) -> dict:
    if not text:
        return {}

    try:
        decoded_text = unquote_plus(text.strip())
        parsed = parse_qs(decoded_text, keep_blank_values=True)

        return {
            key: values[0] if values else ""
            for key, values in parsed.items()
        }

    except ValueError:
        return {}


def parse_url_fields(path: str) -> dict:
    parsed_url = urlparse(path)

    if not parsed_url.query:
        return {}

    return parse_form_text(parsed_url.query)


def parse_json_text(text: str) -> dict:
    try:
        data = json.loads(text)
    except ValueError:
        return {}

    if isinstance(data, dict):
        return {str(key): str(value) for key, value in data.items()}

    return {}


def try_base64_decode(value: str):
    if not value or len(value) < 8:
        return None

    try:
        padded_value = value + "=" * (-len(value) % 4)
        decoded = base64.b64decode(padded_value).decode("utf-8", errors="ignore")
    except ValueError:
        return None

    if decoded and any(char.isprintable() for char in decoded):
        return decoded

    return None


def mask_secret(value: str) -> str:
    """Keep only the first character so alerts never store the real secret."""
    if not value:
        return ""

    return value[0] + "*" * (len(value) - 1)
