# Plaintext HTTP Credential Exposure Lab

An isolated Docker lab that shows why credentials sent over plain HTTP are never safe, even when the client tries to hide them. It pairs an **attack tool** that sniffs and extracts credentials from the wire with a **defense tool** that detects the same exposures and raises alerts without ever storing the real secrets.

> Educational use only. Everything runs on a private Docker bridge network with fake credentials. Do not run these tools on networks or traffic you are not authorized to test.

## What it demonstrates

- Sniffing HTTP traffic with Scapy from a container that shares the victim's network stack.
- Extracting credentials from six different hiding techniques:

| # | Technique | Example |
|---|---|---|
| 1 | Plain form fields | `username=saif&password=12345` |
| 2 | Renamed fields | `user=saif&pwd=12345` |
| 3 | Base64-encoded form body | `data=dXNlcm5hbWU9...` |
| 4 | JSON with Base64 values | `{"username": "c2FpZg==", "password": "MTIzNDU="}` |
| 5 | Credentials hidden in a custom header | `X-Data: dXNlcm5hbWU9...` |
| 6 | HTTP Basic authentication | `Authorization: Basic ...` |

- Detecting all of them on the defense side, plus a simple **brute-force rule** (more than N POST requests from one source within a time window).
- **Masking secrets in alerts** (`12345` is logged as `1****`), so the detector does not become a second copy of the leaked passwords.
- **TCP reassembly** of requests whose headers and body arrive in separate segments, which is how common clients such as Python `requests` send them.

The takeaway: encoding is not encryption. Only TLS (HTTPS) protects credentials in transit.

## Architecture

```
 lab_net 172.31.60.0/24 (Docker bridge)

 +--------------------+    HTTP :5000    +----------------------+
 | http_lab_client    | ---------------> | http_lab_web         |
 | 172.31.60.20        |                  | 172.31.60.10          |
 | victim.py / curl   |                  | fake Flask login API |
 +--------------------+                  +----------------------+
          ^ shares network namespace
 +--------------------+
 | http_lab_monitor   |  attack_tool.py   -> logs/attack_log.jsonl
 | NET_RAW, NET_ADMIN |  defense_tool.py  -> logs/defense_log.jsonl
 +--------------------+
```

## Quick start

Requirements: Docker with Docker Compose.

```bash
docker compose up --build -d
```

Run the defense tool in one terminal:

```bash
docker exec -it http_lab_monitor python3 src/defense_tool.py --log-clean
```

Generate victim traffic (clean requests, every evasion technique and a brute-force burst) in another:

```bash
docker exec -it http_lab_client python3 src/victim.py --evasion all --bruteforce
```

Swap in the attack tool to see the same traffic from the attacker's side:

```bash
docker exec -it http_lab_monitor python3 src/attack_tool.py --show-body
```

Logs are written as JSON Lines to `./logs/` on the host. Stop the lab with `docker compose down`.

More manual test commands (single `curl` requests per technique) are in [docs/demo_commands.md](docs/demo_commands.md).

If `docker compose up` fails with `Pool overlaps with other one on this address space`, another Docker network already uses `172.31.60.0/24`. Change the subnet and the two `ipv4_address` values in `docker-compose.yml`.

## Sample output

Attack tool (sees everything in plaintext):

```
======================================================================
[ATTACK TOOL] Possible HTTP credentials harvested
----------------------------------------------------------------------
From : 172.31.60.20:54638
To   : 172.31.60.10:5000
Path : POST /login
Data : [{'source': 'body_form:base64_form_field:data', 'user_fields': {'username': 'saif'}, 'secret_fields': {'password': '12345'}}]
======================================================================
```

Defense tool on the same kind of traffic (secrets masked) and the brute-force rule:

```
======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52454
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:base64_form:data:password': '1****'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: Possible brute-force behavior
----------------------------------------------------------------------
Source IP : 172.31.60.20
Count     : 6 POST requests in 10 seconds
======================================================================
```

Full recorded run: [docs/sample_run.md](docs/sample_run.md)

## Tool options

| Tool | Option | Default | Purpose |
|---|---|---|---|
| attack / defense | `--interface` | `eth0` | Interface to sniff |
| attack / defense | `--port` | `5000` | TCP port to watch |
| attack | `--show-body` | off | Store the raw HTTP body in the log |
| defense | `--log-clean` | off | Also log requests with no credentials |
| defense | `--min-sensitive-fields` | `1` | Findings needed before an alert |
| defense | `--brute-threshold` / `--brute-window` | `5` / `10s` | Brute-force rule |
| victim | `--evasion` | `basic` | `basic`, `base64`, `json`, `header` or `all` |
| victim | `--bruteforce` | off | Send repeated failed logins |

## Tests

Unit tests cover request reassembly, credential extraction, secret masking and the JSON Lines logger:

```bash
docker compose build web
docker run --rm -v "$(pwd):/repo" -w /repo http-credential-exposure-lab-web \
  sh -c "pip install -q pytest && python -m pytest -q tests"
```

## Project structure

```
http-credential-exposure-lab/
├── src/
│   ├── http_inspect.py    shared parsing, TCP reassembly, masking, JSONL logging
│   ├── attack_tool.py     credential harvester (attacker view)
│   ├── defense_tool.py    traffic inspector with alerts (defender view)
│   ├── victim.py          traffic generator for every technique
│   └── web_server.py      fake Flask login server
├── tests/                 unit tests
├── docs/
│   ├── demo_commands.md   step-by-step manual demo
│   └── sample_run.md      full output of a recorded demo run
├── docker-compose.yml
├── Dockerfile
└── requirements.txt
```

## Limitations

- Plaintext HTTP only; it does not and cannot read TLS traffic.
- Detection is keyword-based: a field named something unexpected (for example `q1=`) is not flagged.
- Reassembly is lab-grade: it relies on `Content-Length` and does not handle chunked bodies, retransmissions or out-of-order segments.
- The brute-force rule counts POSTs per source IP only.

## Author

Saif Ossama. Built for the Professional Training in Cybersecurity course at AASTMT (Computer Science, Cybersecurity).

## License

[MIT](LICENSE)
