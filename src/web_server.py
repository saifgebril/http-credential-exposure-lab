import base64
from urllib.parse import parse_qs

from flask import Flask, jsonify, request

app = Flask(__name__)


def decode_base64_form(encoded_value):
    try:
        decoded_text = base64.b64decode(encoded_value).decode("utf-8", errors="ignore")
        parsed = parse_qs(decoded_text, keep_blank_values=True)

        fields = {}

        for key, values in parsed.items():
            fields[key] = values[0] if values else ""

        return fields

    except Exception:
        return {}


def get_username_and_password():
    username = None
    password = None

    # Normal form fields: username/password or user/pwd
    if request.form:
        username = request.form.get("username") or request.form.get("user")
        password = (
            request.form.get("password")
            or request.form.get("pwd")
            or request.form.get("pass")
        )

    # Base64 body evasion: data=base64("username=saif&password=12345")
    encoded_data = request.form.get("data") or request.args.get("data")

    if encoded_data:
        decoded_fields = decode_base64_form(encoded_data)

        username = (
            decoded_fields.get("username")
            or decoded_fields.get("user")
            or username
        )

        password = (
            decoded_fields.get("password")
            or decoded_fields.get("pwd")
            or decoded_fields.get("pass")
            or password
        )

    # JSON evasion: {"username": "base64(saif)", "password": "base64(12345)"}
    if request.is_json:
        json_data = request.get_json(silent=True) or {}

        for key, value in json_data.items():
            if not isinstance(value, str):
                continue

            try:
                decoded_value = base64.b64decode(value).decode("utf-8", errors="ignore")
            except Exception:
                decoded_value = value

            clean_key = key.lower()

            if clean_key in ("username", "user", "login", "email"):
                username = decoded_value

            if clean_key in ("password", "pwd", "pass", "secret", "token"):
                password = decoded_value

    # Header evasion: X-Data: base64("username=saif&password=12345")
    header_data = request.headers.get("X-Data") or request.headers.get("X-Debug-Info")

    if header_data:
        decoded_fields = decode_base64_form(header_data)

        username = (
            decoded_fields.get("username")
            or decoded_fields.get("user")
            or username
        )

        password = (
            decoded_fields.get("password")
            or decoded_fields.get("pwd")
            or decoded_fields.get("pass")
            or password
        )

    return username, password


@app.route("/", methods=["GET"])
def home():
    print("[WEB SERVER] Clean home page request received", flush=True)

    return """
    <h1>Plaintext HTTP Credential Exposure Lab</h1>
    <p>This is clean HTTP traffic.</p>
    <p>Use /login with POST to send fake credentials.</p>
    """


@app.route("/search", methods=["GET"])
def search():
    query = request.args.get("q", "")

    print("=" * 60, flush=True)
    print("[WEB SERVER] Clean search request received", flush=True)
    print(f"[WEB SERVER] Query: {query}", flush=True)
    print("=" * 60, flush=True)

    return jsonify({
        "status": "ok",
        "message": "Clean search request",
        "query": query
    })


@app.route("/login", methods=["POST"])
def login():
    username, password = get_username_and_password()

    print("=" * 60, flush=True)
    print("[WEB SERVER] Login request received", flush=True)
    print(f"[WEB SERVER] Form data: {request.form.to_dict()}", flush=True)
    print(f"[WEB SERVER] JSON data: {request.get_json(silent=True)}", flush=True)
    print(f"[WEB SERVER] X-Data header: {request.headers.get('X-Data')}", flush=True)
    print(f"[WEB SERVER] Extracted username: {username}", flush=True)
    print(f"[WEB SERVER] Extracted password: {password}", flush=True)
    print("=" * 60, flush=True)

    if username and password:
        return jsonify({
            "status": "received",
            "message": "Fake login data received for lab testing only",
            "username": username,
            "password": password
        })

    return jsonify({
        "status": "error",
        "message": "No credentials found"
    }), 400


if __name__ == "__main__":
    print("[WEB SERVER] Starting fake HTTP server on port 5000", flush=True)
    app.run(host="0.0.0.0", port=5000)