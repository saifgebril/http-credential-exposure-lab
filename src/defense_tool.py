import argparse
import queue
import threading
import time
from collections import defaultdict

from scapy.all import sniff, IP, TCP

from http_inspect import (
    HttpRequestAssembler,
    current_time,
    get_flow_key,
    get_packet_bytes,
    log_writer,
    mask_secret,
    parse_form_text,
    parse_http_request,
    parse_json_text,
    parse_url_fields,
    try_base64_decode,
)


SENSITIVE_KEYS = {
    "password", "pass", "passwd", "pwd", "passcode",
    "secret", "token", "apikey", "api_key", "auth"
}

HEADERS_TO_CHECK = {
    "x-data", "x-debug-info", "authorization"
}


def detect_sensitive_fields(fields, source_name):
    detected = {}

    for key, value in fields.items():
        clean_key = key.lower().strip()

        if clean_key in SENSITIVE_KEYS:
            detected[f"{source_name}:{key}"] = mask_secret(value)

    return detected


def deep_inspect_fields(fields, source_name):
    detected = {}

    detected.update(detect_sensitive_fields(fields, source_name))

    for key, value in fields.items():
        decoded_value = try_base64_decode(value)

        if not decoded_value:
            continue

        decoded_form_fields = parse_form_text(decoded_value)
        decoded_json_fields = parse_json_text(decoded_value)

        detected.update(
            detect_sensitive_fields(
                decoded_form_fields,
                f"{source_name}:base64_form:{key}"
            )
        )

        detected.update(
            detect_sensitive_fields(
                decoded_json_fields,
                f"{source_name}:base64_json:{key}"
            )
        )

        clean_key = key.lower().strip()

        if clean_key in SENSITIVE_KEYS:
            detected[f"{source_name}:base64_value:{key}"] = mask_secret(decoded_value)

    return detected


def detect_headers(headers):
    detected = {}

    for key, value in headers.items():
        clean_key = key.lower().strip()

        if clean_key not in HEADERS_TO_CHECK:
            continue

        if clean_key == "authorization" and value.lower().startswith("basic "):
            encoded_part = value.split(" ", 1)[1].strip()
            decoded = try_base64_decode(encoded_part)

            if decoded:
                username, _, password = decoded.partition(":")
                detected["header:authorization_basic"] = (
                    f"{username}:{mask_secret(password)}"
                )

        decoded_header = try_base64_decode(value)

        if decoded_header:
            decoded_fields = parse_form_text(decoded_header)
            detected.update(
                detect_sensitive_fields(
                    decoded_fields,
                    f"header:{key}:base64_form"
                )
            )

    return detected


def build_alert(packet, request, alert_type, severity, reasons):
    source_ip = packet[IP].src if packet.haslayer(IP) else "unknown"
    destination_ip = packet[IP].dst if packet.haslayer(IP) else "unknown"
    source_port = packet[TCP].sport if packet.haslayer(TCP) else "unknown"
    destination_port = packet[TCP].dport if packet.haslayer(TCP) else "unknown"

    return {
        "timestamp": current_time(),
        "tool": "HTTP Traffic Inspector",
        "event": "alert",
        "alert_type": alert_type,
        "severity": severity,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "http_method": request["method"],
        "host": request["host"],
        "path": request["path"],
        "reasons": reasons
    }


def check_bruteforce(packet, request, post_times, threshold, window, log_queue):
    if request["method"] != "POST":
        return

    source_ip = packet[IP].src if packet.haslayer(IP) else "unknown"
    current = time.time()

    post_times[source_ip].append(current)

    post_times[source_ip] = [
        item for item in post_times[source_ip]
        if current - item <= window
    ]

    post_count = len(post_times[source_ip])

    if post_count == threshold + 1:
        alert = build_alert(
            packet,
            request,
            "POSSIBLE_BRUTE_FORCE",
            "medium",
            [
                {
                    "type": "post_rate",
                    "description": f"{post_count} POST requests in {window} seconds"
                }
            ]
        )

        print()
        print("=" * 70)
        print("[DEFENSE TOOL] ALERT: Possible brute-force behavior")
        print("-" * 70)
        print(f"Source IP : {source_ip}")
        print(f"Count     : {post_count} POST requests in {window} seconds")
        print("=" * 70, flush=True)

        log_queue.put(alert)


def check_credentials(packet, request, min_sensitive_fields, log_queue):
    body_form_fields = parse_form_text(request["body"])
    body_json_fields = parse_json_text(request["body"])
    url_fields = parse_url_fields(request["path"])

    detected_body_form = deep_inspect_fields(body_form_fields, "body_form")
    detected_body_json = deep_inspect_fields(body_json_fields, "body_json")
    detected_url = deep_inspect_fields(url_fields, "url")
    detected_headers = detect_headers(request["headers"])

    reasons = []

    if detected_body_form:
        reasons.append({
            "type": "body_form_detection",
            "description": "Sensitive field found in form body or decoded form value",
            "fields": detected_body_form
        })

    if detected_body_json:
        reasons.append({
            "type": "body_json_detection",
            "description": "Sensitive field found in JSON body or decoded JSON value",
            "fields": detected_body_json
        })

    if detected_url:
        reasons.append({
            "type": "url_detection",
            "description": "Sensitive field found in URL query string",
            "fields": detected_url
        })

    if detected_headers:
        reasons.append({
            "type": "header_detection",
            "description": "Sensitive field found in header or decoded header value",
            "fields": detected_headers
        })

    sensitive_count = (
        len(detected_body_form)
        + len(detected_body_json)
        + len(detected_url)
        + len(detected_headers)
    )

    if sensitive_count < min_sensitive_fields:
        return False

    alert = build_alert(
        packet,
        request,
        "HTTP_CREDENTIAL_EXPOSURE",
        "high",
        reasons
    )

    print()
    print("=" * 70)
    print("[DEFENSE TOOL] ALERT: HTTP credential exposure detected")
    print("-" * 70)
    print(f"From : {alert['source_ip']}:{alert['source_port']}")
    print(f"To   : {alert['destination_ip']}:{alert['destination_port']}")
    print(f"Path : {request['method']} {request['path']}")
    print(f"Why  : {reasons}")
    print("=" * 70, flush=True)

    log_queue.put(alert)

    return True


def log_clean_request(request, log_queue):
    clean_event = {
        "timestamp": current_time(),
        "tool": "HTTP Traffic Inspector",
        "event": "clean_http_request",
        "http_method": request["method"],
        "host": request["host"],
        "path": request["path"],
        "note": "No sensitive credential field detected"
    }

    print(f"[DEFENSE TOOL] CLEAN: {request['method']} {request['path']}", flush=True)
    log_queue.put(clean_event)


def handle_packet(
    packet,
    assembler,
    log_queue,
    min_sensitive_fields,
    log_clean,
    post_times,
    brute_threshold,
    brute_window
):
    if not (packet.haslayer(IP) and packet.haslayer(TCP)):
        return

    payloads = assembler.feed(get_flow_key(packet), get_packet_bytes(packet))

    for payload in payloads:
        request = parse_http_request(payload)

        if request is None:
            continue

        check_bruteforce(
            packet,
            request,
            post_times,
            brute_threshold,
            brute_window,
            log_queue
        )

        alert_created = check_credentials(
            packet,
            request,
            min_sensitive_fields,
            log_queue
        )

        if not alert_created and log_clean:
            log_clean_request(request, log_queue)


def start_sniffer(
    interface,
    port,
    log_queue,
    min_sensitive_fields,
    log_clean,
    brute_threshold,
    brute_window
):
    post_times = defaultdict(list)
    assembler = HttpRequestAssembler()

    print()
    print("=" * 70)
    print("[DEFENSE TOOL] HTTP Traffic Inspector started")
    print("-" * 70)
    print(f"Interface             : {interface}")
    print(f"TCP Port              : {port}")
    print("Features              : normal fields, pwd, Base64, JSON, headers")
    print(f"Minimum Alert Fields  : {min_sensitive_fields}")
    print(f"Brute-force Rule      : more than {brute_threshold} POSTs in {brute_window}s")
    print("Status                : Waiting for HTTP traffic...")
    print("=" * 70, flush=True)

    sniff(
        iface=interface,
        filter=f"tcp port {port}",
        prn=lambda packet: handle_packet(
            packet,
            assembler,
            log_queue,
            min_sensitive_fields,
            log_clean,
            post_times,
            brute_threshold,
            brute_window
        ),
        store=False
    )


def main():
    parser = argparse.ArgumentParser(
        description="HTTP traffic inspector for the plaintext-HTTP Docker lab"
    )

    parser.add_argument("--interface", default="eth0", help="Network interface")
    parser.add_argument("--port", type=int, default=5000, help="TCP port")
    parser.add_argument(
        "--log",
        default="logs/defense_log.jsonl",
        help="Path to the JSON Lines defense log"
    )
    parser.add_argument(
        "--min-sensitive-fields",
        type=int,
        default=1,
        help="Minimum sensitive findings before alert"
    )
    parser.add_argument(
        "--log-clean",
        action="store_true",
        help="Log clean HTTP requests"
    )
    parser.add_argument(
        "--brute-threshold",
        type=int,
        default=5,
        help="POST request count before brute-force alert"
    )
    parser.add_argument(
        "--brute-window",
        type=int,
        default=10,
        help="Time window for brute-force detection"
    )

    args = parser.parse_args()

    log_queue = queue.Queue()

    writer = threading.Thread(
        target=log_writer,
        args=(args.log, log_queue),
        daemon=True
    )

    writer.start()

    try:
        start_sniffer(
            args.interface,
            args.port,
            log_queue,
            args.min_sensitive_fields,
            args.log_clean,
            args.brute_threshold,
            args.brute_window
        )

    except KeyboardInterrupt:
        print()
        print("[DEFENSE TOOL] Stopping...")
        log_queue.put("STOP")
        writer.join(timeout=2)
        print("[DEFENSE TOOL] Stopped cleanly")


if __name__ == "__main__":
    main()