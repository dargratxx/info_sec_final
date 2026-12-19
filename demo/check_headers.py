import sys
import requests

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5002"

EXPECTED = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
]


def main():
    r = requests.get(f"{BASE}/login")
    print(f"Target: {BASE}\n")
    present = 0
    for h in EXPECTED:
        value = r.headers.get(h)
        if value:
            present += 1
            print(f"  [ OK ] {h}: {value}")
        else:
            print(f"  [MISS] {h}")
    print(f"\n {present}/{len(EXPECTED)} security headers present")


if __name__ == "__main__":
    main()
