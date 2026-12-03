# Manual demo, step by step

All commands run from the repository root. Use two or three terminals.

## 1. Start the lab

```bash
docker compose up --build -d
docker ps          # expect http_lab_web, http_lab_client, http_lab_monitor
```

Check the container addresses:

```bash
docker exec http_lab_web hostname -I      # 172.31.60.10
docker exec http_lab_client hostname -I   # 172.31.60.20
```

## 2. Attacker view

Terminal 1:

```bash
docker exec -it http_lab_monitor python3 src/attack_tool.py --show-body
```

Terminal 2, one request per technique:

```bash
# Plain form fields
docker exec http_lab_client curl -s -X POST http://web:5000/login -d "username=saif&password=12345"

# Renamed fields
docker exec http_lab_client curl -s -X POST http://web:5000/login -d "user=saif&pwd=12345"

# Base64-encoded form body
docker exec http_lab_client curl -s -X POST http://web:5000/login -d "data=dXNlcm5hbWU9c2FpZiZwYXNzd29yZD0xMjM0NQ=="

# Credentials hidden in a custom header
docker exec http_lab_client curl -s -X POST http://web:5000/login -d "action=ping&dummy=value" \
  -H "X-Data: dXNlcm5hbWU9c2FpZiZwYXNzd29yZD0xMjM0NQ=="

# HTTP Basic authentication
docker exec http_lab_client curl -s -u saif:12345 -X POST http://web:5000/login

# Everything at once, including JSON with Base64 values
docker exec http_lab_client python3 src/victim.py --evasion all
```

Expected in terminal 1: `[ATTACK TOOL] Possible HTTP credentials harvested` with the plaintext values. Stop with Ctrl+C and read the log:

```bash
cat logs/attack_log.jsonl
```

## 3. Defender view

Terminal 1:

```bash
docker exec -it http_lab_monitor python3 src/defense_tool.py --log-clean
```

Terminal 2:

```bash
# Clean traffic: no alert
docker exec http_lab_client curl -s http://web:5000/
docker exec http_lab_client curl -s "http://web:5000/search?q=hello"

# Credential traffic: one alert each, secrets masked
docker exec http_lab_client python3 src/victim.py --evasion all

# Brute-force burst: one extra alert once the threshold is crossed
docker exec http_lab_client python3 src/victim.py --evasion basic --bruteforce
```

Expected in terminal 1: `CLEAN: GET /`, `ALERT: HTTP credential exposure detected` with values like `1****`, and `ALERT: Possible brute-force behavior`. The log is in `logs/defense_log.jsonl`.

## 4. Stop the lab

```bash
docker compose down
```
