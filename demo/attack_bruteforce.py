import re
import sys
import requests

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5002"
USER = sys.argv[2] if len(sys.argv) > 2 else "alice"
ATTEMPTS = 8

WORDLIST = ["123456", "password", "letmein", "admin", "qwerty",
            "welcome", "monkey", "dragon"]


def get_csrf(session):
    r = session.get(f"{BASE}/login")
    m = re.search(r'name="csrf_token" value="([a-f0-9]+)"', r.text)
    return m.group(1) if m else ""


def main():
    s = requests.Session()
    print(f"Target : {BASE}  user: {USER}")
    locked_at = None
    for i in range(ATTEMPTS):
        data = {"username": USER, "password": WORDLIST[i % len(WORDLIST)]}
        token = get_csrf(s)
        if token:
            data["csrf_token"] = token
        r = s.post(f"{BASE}/login", data=data, allow_redirects=True)
        status = "LOCKED" if "locked" in r.text.lower() else "rejected"
        print(f"  attempt {i+1:>2}: {status}")
        if status == "LOCKED" and locked_at is None:
            locked_at = i + 1

    print()
    if locked_at:
        print(f"account locked after {locked_at} attempts - "
              "brute-force protection works")
    else:
        print("NO lockout - the app allows unlimited guessing")


if __name__ == "__main__":
    main()