# hardening checklist

this table maps each security control in the hardened app to the threat it
addresses, the place in the code where it lives, and the relevant industry
standard. the compliance columns reference the owasp top 10 (2021) and the
banking-specific regulations pci dss and glba.

| # | threat | control implemented | where (file) | owasp top 10 | pci dss / glba |
|---|--------|---------------------|--------------|--------------|----------------|
| 1 | sql injection | parameterized queries (`?` placeholders) everywhere | `hardened/app.py` | a03: injection | pci dss 6.2.4 |
| 2 | credential theft from db | salted password hashing (scrypt), never plaintext | `hardened/security.py` → `hash_password` | a02: cryptographic failures | pci dss 8.3.1 / glba safeguards |
| 3 | brute-force password guessing | failed-attempt counter + account lockout (5 tries → 15 min) | `hardened/security.py` → `register_failure`, `is_locked` | a07: identification & auth failures | pci dss 8.3.4 |
| 4 | session hijacking / theft | httponly + samesite cookies, random 256-bit secret, idle timeout | `hardened/config.py`, `app.py` | a05: security misconfiguration | pci dss 8.2 |
| 5 | session fixation | session cleared and reissued on successful login | `hardened/app.py` → `login` | a07 | — |
| 6 | cross-site request forgery | per-session csrf token, constant-time compare | `hardened/security.py` → `check_csrf` | a01: broken access control | — |
| 7 | clickjacking / xss / mime sniffing | security headers (csp, x-frame-options, etc.) | `hardened/security.py` → `apply_security_headers` | a05 | — |
| 8 | username enumeration | generic "invalid username or password" message | `hardened/app.py` → `login` | a07 | — |
| 9 | business-logic abuse (negative/overdraft transfers) | input validation + balance check + atomic transaction | `hardened/app.py` → `transfer` | a04: insecure design | — |
| 10 | no visibility into attacks | audit log + login-attempt log (simple ids data) | `hardened/security.py` → `audit`, `log_login_attempt` | a09: security logging failures | pci dss 10.2 |
| 11 | secrets in source code | secret key from env var / gitignored file | `hardened/config.py` → `load_secret_key` | a05 | glba safeguards |
| 12 | plain http / network sniffing | tls termination + hsts at the reverse proxy | `deploy/nginx.conf` | a02 | pci dss 4.2 |
| 13 | ddos / request flooding | nginx rate limiting + connection limits | `deploy/nginx.conf` | a05 | — |
| 14 | weak passwords | password policy (length + letters + digits) | `hardened/security.py` → `password_is_strong` | a07 | pci dss 8.3.6 |

## notes
`SESSION_COOKIE_SECURE` is `false` in `config.py` only so the app runs over
plain `http://127.0.0.1` for the local demo. on a real https server it must
be `true` so the session cookie is never sent over plain http.