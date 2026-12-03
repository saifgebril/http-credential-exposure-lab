import argparse
import base64
import time

import requests


def base64_form(data):
    form_text = "&".join(f"{key}={value}" for key, value in data.items())
    return base64.b64encode(form_text.encode()).decode()


def base64_value(value):
    return base64.b64encode(value.encode()).decode()


def print_section(title):
    print()
    print("=" * 70)
    print(f"[VICTIM] {title}")
    print("=" * 70)


def send_get(title, url):
    print_section(title)
    print(f"GET {url}")

    try:
        response = requests.get(url, timeout=5)
        print(f"Status: {response.status_code}")
        print(f"Response preview: {response.text[:140]}")

    except requests.RequestException as error:
        print(f"Request failed: {error}")


def send_post(title, url, data=None, json_data=None, headers=None):
    print_section(title)
    print(f"POST {url}")

    if data:
        print(f"Form data: {data}")

    if json_data:
        print(f"JSON data: {json_data}")

    if headers:
        print(f"Headers: {headers}")

    try:
        response = requests.post(
            url,
            data=data,
            json=json_data,
            headers=headers,
            timeout=5
        )

        print(f"Status: {response.status_code}")
        print(f"Response preview: {response.text[:140]}")

    except requests.RequestException as error:
        print(f"Request failed: {error}")


def send_clean_traffic(server, delay):
    send_get("Clean home page request", f"{server}/")
    time.sleep(delay)

    send_get("Clean search request", f"{server}/search?q=hello")
    time.sleep(delay)


def send_normal_credentials(server, delay):
    send_post(
        "Normal credential request",
        f"{server}/login",
        data={
            "username": "saif",
            "password": "12345"
        }
    )

    time.sleep(delay)


def send_pwd_evasion(server, delay):
    send_post(
        "Simple evasion request using user/pwd",
        f"{server}/login",
        data={
            "user": "saif",
            "pwd": "12345"
        }
    )

    time.sleep(delay)


def send_base64_body_evasion(server, delay):
    encoded = base64_form({
        "username": "saif",
        "password": "12345"
    })

    send_post(
        "Advanced evasion: credentials hidden in Base64 body field",
        f"{server}/login",
        data={
            "data": encoded
        }
    )

    time.sleep(delay)


def send_json_base64_evasion(server, delay):
    send_post(
        "Advanced evasion: JSON body with Base64 encoded values",
        f"{server}/login",
        json_data={
            "username": base64_value("saif"),
            "password": base64_value("12345")
        }
    )

    time.sleep(delay)


def send_header_evasion(server, delay):
    encoded = base64_form({
        "username": "saif",
        "password": "12345"
    })

    send_post(
        "Advanced evasion: credentials hidden in X-Data header",
        f"{server}/login",
        data={
            "action": "ping",
            "dummy": "value"
        },
        headers={
            "X-Data": encoded
        }
    )

    time.sleep(delay)


def send_bruteforce(server):
    print_section("Brute-force style traffic")

    for number in range(7):
        encoded = base64_form({
            "username": f"test{number}",
            "password": "wrongpass"
        })

        send_post(
            f"Repeated login attempt {number + 1}",
            f"{server}/login",
            data={
                "data": encoded
            }
        )

        time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser(
        description="Victim traffic generator for the plaintext-HTTP lab"
    )

    parser.add_argument(
        "--server",
        default="http://web:5000",
        help="Target server URL"
    )

    parser.add_argument(
        "--delay",
        type=float,
        default=1.0,
        help="Delay between requests"
    )

    parser.add_argument(
        "--evasion",
        choices=["basic", "base64", "json", "header", "all"],
        default="basic",
        help="Traffic mode to generate"
    )

    parser.add_argument(
        "--bruteforce",
        action="store_true",
        help="Send repeated login attempts"
    )

    args = parser.parse_args()

    server = args.server.rstrip("/")

    print()
    print("=" * 70)
    print("[VICTIM] Starting victim traffic generator")
    print("-" * 70)
    print(f"Target server: {server}")
    print(f"Evasion mode : {args.evasion}")
    print("=" * 70)

    send_clean_traffic(server, args.delay)

    if args.evasion in ("basic", "all"):
        send_normal_credentials(server, args.delay)
        send_pwd_evasion(server, args.delay)

    if args.evasion in ("base64", "all"):
        send_base64_body_evasion(server, args.delay)

    if args.evasion in ("json", "all"):
        send_json_base64_evasion(server, args.delay)

    if args.evasion in ("header", "all"):
        send_header_evasion(server, args.delay)

    if args.bruteforce:
        send_bruteforce(server)

    print_section("Traffic generation finished")


if __name__ == "__main__":
    main()