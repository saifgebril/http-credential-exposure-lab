import json
import os
import queue
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from attack_tool import find_all_credentials  # noqa: E402
from defense_tool import deep_inspect_fields, detect_headers  # noqa: E402
from http_inspect import (  # noqa: E402
    HttpRequestAssembler,
    log_writer,
    mask_secret,
    parse_form_text,
    parse_http_request,
)

FLOW = ("172.31.60.20", 40000, "172.31.60.10", 5000)
BODY = b"username=saif&password=12345"
HEADERS = (
    b"POST /login HTTP/1.1\r\nHost: web:5000\r\n"
    b"Content-Type: application/x-www-form-urlencoded\r\n"
    b"Content-Length: " + str(len(BODY)).encode() + b"\r\n\r\n"
)


def test_assembler_joins_headers_and_body_sent_separately():
    assembler = HttpRequestAssembler()

    assert assembler.feed(FLOW, HEADERS) == []
    requests = assembler.feed(FLOW, BODY)

    assert len(requests) == 1
    assert parse_http_request(requests[0])["body"] == BODY.decode()


def test_assembler_handles_request_in_one_segment():
    assembler = HttpRequestAssembler()

    assert len(assembler.feed(FLOW, HEADERS + BODY)) == 1


def test_assembler_ignores_non_http_data():
    assert HttpRequestAssembler().feed(FLOW, b"\x16\x03\x01 TLS bytes") == []


def test_attack_tool_finds_base64_header_credentials():
    request = parse_http_request(
        "POST /login HTTP/1.1\r\nX-Data: dXNlcm5hbWU9c2FpZiZwYXNzd29yZD0xMjM0NQ==\r\n\r\n"
        "action=ping"
    )

    findings = find_all_credentials(request)

    assert any(f["secret_fields"].get("password") == "12345" for f in findings)


def test_defense_tool_masks_detected_secrets():
    detected = deep_inspect_fields(parse_form_text("user=saif&pwd=12345"), "body_form")

    assert detected == {"body_form:pwd": "1****"}


def test_defense_tool_masks_basic_auth_password():
    detected = detect_headers({"authorization": "Basic c2FpZjpzdXBlcnNlY3JldA=="})

    assert detected["header:authorization_basic"] == "saif:s**********"


def test_mask_secret_keeps_only_first_character():
    assert mask_secret("hunter2") == "h******"
    assert mask_secret("") == ""


def test_log_writer_writes_json_lines(tmp_path):
    log_path = tmp_path / "events.jsonl"
    log_queue = queue.Queue()
    log_queue.put({"event": "a"})
    log_queue.put({"event": "b"})
    log_queue.put("STOP")

    log_writer(str(log_path), log_queue)

    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["event"] for line in lines] == ["a", "b"]
