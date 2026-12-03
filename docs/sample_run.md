# Recorded demo run

Real output from two victim runs that overlapped in time: `victim.py --evasion all --bruteforce`
and `victim.py --evasion all`, each followed by one HTTP Basic request. That is why the defense
section shows each technique twice and the clean requests interleaved. The attack tool section
covers the second run only. Every request was detected exactly once (unique source ports).
Note that the defense tool never shows the real password; the attack tool does.

## Defense tool

```
======================================================================
[DEFENSE TOOL] HTTP Traffic Inspector started
----------------------------------------------------------------------
Interface             : eth0
TCP Port              : 5000
Features              : normal fields, pwd, Base64, JSON, headers
Minimum Alert Fields  : 1
Brute-force Rule      : more than 5 POSTs in 10s
Status                : Waiting for HTTP traffic...
======================================================================
[DEFENSE TOOL] CLEAN: GET /
[DEFENSE TOOL] CLEAN: GET /search?q=hello

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52444
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:password': '1****'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52450
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:pwd': '1****'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52454
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:base64_form:data:password': '1****'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52466
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_json_detection', 'description': 'Sensitive field found in JSON body or decoded JSON value', 'fields': {'body_json:password': 'M*******', 'body_json:base64_value:password': '1****'}}]
======================================================================
[DEFENSE TOOL] CLEAN: GET /

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52490
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'header_detection', 'description': 'Sensitive field found in header or decoded header value', 'fields': {'header:x-data:base64_form:password': '1****'}}]
======================================================================
[DEFENSE TOOL] CLEAN: GET /search?q=hello

======================================================================
[DEFENSE TOOL] ALERT: Possible brute-force behavior
----------------------------------------------------------------------
Source IP : 172.31.60.20
Count     : 6 POST requests in 10 seconds
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52502
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:base64_form:data:password': 'w********'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52506
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:password': '1****'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52510
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:pwd': '1****'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52512
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:base64_form:data:password': 'w********'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52524
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:base64_form:data:password': '1****'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52530
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_json_detection', 'description': 'Sensitive field found in JSON body or decoded JSON value', 'fields': {'body_json:password': 'M*******', 'body_json:base64_value:password': '1****'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52534
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:base64_form:data:password': 'w********'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52540
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'header_detection', 'description': 'Sensitive field found in header or decoded header value', 'fields': {'header:x-data:base64_form:password': '1****'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52544
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:base64_form:data:password': 'w********'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52548
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'header_detection', 'description': 'Sensitive field found in header or decoded header value', 'fields': {'header:authorization_basic': 'saif:1****'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52558
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:base64_form:data:password': 'w********'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:52574
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:base64_form:data:password': 'w********'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:54938
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'body_form_detection', 'description': 'Sensitive field found in form body or decoded form value', 'fields': {'body_form:base64_form:data:password': 'w********'}}]
======================================================================

======================================================================
[DEFENSE TOOL] ALERT: HTTP credential exposure detected
----------------------------------------------------------------------
From : 172.31.60.20:54950
To   : 172.31.60.10:5000
Path : POST /login
Why  : [{'type': 'header_detection', 'description': 'Sensitive field found in header or decoded header value', 'fields': {'header:authorization_basic': 'saif:1****'}}]
======================================================================
```

## Attack tool

```
======================================================================
[ATTACK TOOL] HTTP Credential Harvester started
----------------------------------------------------------------------
Interface : eth0
TCP Port  : 5000
Features  : normal fields, pwd evasion, Base64, JSON, headers
Status    : Waiting for HTTP credential traffic...
======================================================================

======================================================================
[ATTACK TOOL] Possible HTTP credentials harvested
----------------------------------------------------------------------
From : 172.31.60.20:54608
To   : 172.31.60.10:5000
Path : POST /login
Data : [{'source': 'body_form', 'user_fields': {'username': 'saif'}, 'secret_fields': {'password': '12345'}}]
======================================================================

======================================================================
[ATTACK TOOL] Possible HTTP credentials harvested
----------------------------------------------------------------------
From : 172.31.60.20:54624
To   : 172.31.60.10:5000
Path : POST /login
Data : [{'source': 'body_form', 'user_fields': {'user': 'saif'}, 'secret_fields': {'pwd': '12345'}}]
======================================================================

======================================================================
[ATTACK TOOL] Possible HTTP credentials harvested
----------------------------------------------------------------------
From : 172.31.60.20:54638
To   : 172.31.60.10:5000
Path : POST /login
Data : [{'source': 'body_form:base64_form_field:data', 'user_fields': {'username': 'saif'}, 'secret_fields': {'password': '12345'}}]
======================================================================

======================================================================
[ATTACK TOOL] Possible HTTP credentials harvested
----------------------------------------------------------------------
From : 172.31.60.20:54652
To   : 172.31.60.10:5000
Path : POST /login
Data : [{'source': 'body_json', 'user_fields': {'username': 'c2FpZg=='}, 'secret_fields': {'password': 'MTIzNDU='}}, {'source': 'body_json:base64_value:username', 'user_fields': {'username': 'saif'}, 'secret_fields': {}}, {'source': 'body_json:base64_value:password', 'user_fields': {}, 'secret_fields': {'password': '12345'}}]
======================================================================

======================================================================
[ATTACK TOOL] Possible HTTP credentials harvested
----------------------------------------------------------------------
From : 172.31.60.20:54658
To   : 172.31.60.10:5000
Path : POST /login
Data : [{'source': 'header:x-data:base64_form', 'user_fields': {'username': 'saif'}, 'secret_fields': {'password': '12345'}}]
======================================================================

======================================================================
[ATTACK TOOL] Possible HTTP credentials harvested
----------------------------------------------------------------------
From : 172.31.60.20:54666
To   : 172.31.60.10:5000
Path : POST /login
Data : [{'source': 'header:authorization_basic', 'user_fields': {'basic_username': 'saif'}, 'secret_fields': {'basic_password': '12345'}}]
======================================================================
```
