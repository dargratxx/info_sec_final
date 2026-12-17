# Security Hardening for an Online Banking Platform

A small Flask-based online banking application, built in two versions to show security hardening in practice:

`vulnerable/` - an intentionally insecure "before" version.
`hardened/` — the same app with 14 security controls applied "after".

The point of the project is the gap between the two versions and how each
weakness is closed. A set of attack scripts in `demo/` proves that attacks
that succeed against the vulnerable version are blocked by the hardened one.

> Educational project. The "vulnerable" app is deliberately broken and must never be deployed or used with real data.

Online banking is one of the most heavily regulated software categories. Two
standards shape its security requirements, and this project maps its controls
to both:

**PCI DSS** — Payment Card Industry Data Security Standard, applies wherever card data is stored, processed, or transmitted.
**GLBA** — Gramm-Leach-Bliley Act, which obliges U.S. financial institutions to protect customer financial information, the "Safeguards Rule".

The full mapping of each control to OWASP Top 10 / PCI DSS / GLBA is in
[`docs/hardening-checklist.md`](docs/hardening-checklist.md).

# Project structure
```
banking-hardening/
├── vulnerable/          
│   ├── app.py
│   ├── schema.sql
│   └── templates/
├── hardened/            
│   ├── app.py           # routes, each with security controls applied
│   ├── security.py      # reusable security helpers (hashing, CSRF, lockout)
│   ├── config.py        # session/cookie/lockout configuration
│   ├── schema.sql       # adds hash, lockout and audit-log tables
│   └── templates/
├── demo/                # attack scripts that prove the controls work
│   ├── attack_sqli.py
│   ├── attack_bruteforce.py
│   └── check_headers.py
├── deploy/
│   └── nginx.conf       # hardened reverse-proxy config
├── docs/
│   └── hardening-checklist.md
├── requirements.txt
└── README.md
```

# What was hardened

| Area | Vulnerable version | Hardened version |
|------|--------------------|------------------|
| SQL queries | string concatenation (injectable) | parameterized queries |
| Passwords | stored & compared in plaintext | salted hash (scrypt), constant-time check |
| Brute force | unlimited attempts | lock account after 5 failures for 15 min |
| Sessions | guessable secret `"123456"`, no flags | random 256-bit secret, HttpOnly + SameSite, 5-min timeout, reissued on login |
| CSRF | none | per-session token, checked on every POST |
| HTTP headers | none | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| Transfers | negative amounts, no balance check | validated, balance-checked, atomic transaction |
| Logging | none | login-attempt log + audit log of sensitive actions |
| Secrets | hard-coded in source | loaded from env var / gitignored file |
| Transport | plain HTTP | TLS + HSTS via Nginx (`deploy/nginx.conf`) |

# How to run

Requires Python 3.10+.

```bash
# 1. install dependencies
pip install -r requirements.txt

# 2. run the HARDENED app
cd hardened
python app.py
# http://127.0.0.1:5002
```

Demo users (created automatically):

| Username | Password |
|----------|-------------|
| alice | `Password123!` |
| bob | `Qwerty12345` |

To run the vulnerable version for comparison, open a second terminal:

```bash
cd vulnerable
python app.py
# http://127.0.0.1:5001
```

- Demonstrating the hardening

With one or both apps running, run the attack scripts. Each takes the target
URL as an argument (`:5001` = vulnerable, `:5002` = hardened).

1. SQL injection — authentication bypass
```bash
python demo/attack_sqli.py http://127.0.0.1:5001   # LOGIN BYPASSED
python demo/attack_sqli.py http://127.0.0.1:5002   # blocked
```
The payload `' OR '1'='1' --` logs straight into the vulnerable app. The
hardened app uses parameterized queries, so the payload is treated as a
literal (non-existent) username.

2. Brute force — account lockout
```bash
python demo/attack_bruteforce.py http://127.0.0.1:5001 alice   # never locks
python demo/attack_bruteforce.py http://127.0.0.1:5002 alice   # locked after 5
```

3. Security headers
```bash
python demo/check_headers.py http://127.0.0.1:5001   # 0/5 present
python demo/check_headers.py http://127.0.0.1:5002   # 5/5 present
```

You can also check the audit trail after logging in and transferring money:

```bash
sqlite3 hardened/hardened.db "SELECT ts, action, detail FROM audit_log;"
sqlite3 hardened/hardened.db "SELECT ts, username, success FROM login_attempts;"
```

# Production deployment (Nginx)

Flask's built-in server is for development only. In production the app runs
behind Nginx, which terminates TLS and rate-limits requests. The configuration
in [`deploy/nginx.conf`](deploy/nginx.conf) adds:

- HTTP - HTTPS redirect and TLS 1.2/1.3 only
- a stricter rate limit on `/login` (brute-force / DDoS mitigation)
- per-IP connection limits
- security headers at the proxy layer (defense in depth)
- `server_tokens off` to hide the Nginx version

# Mapping to standards

Every control is mapped to the OWASP Top 10 (2021) and to PCI DSS / GLBA in
[`docs/hardening-checklist.md`](docs/hardening-checklist.md). Highlights:

- A03 Injection - parameterized queries
- A02 Cryptographic Failures - password hashing + TLS
- A07 Auth Failures - lockout, generic errors, session reissue
- A09 Logging Failures - audit + login-attempt logs
