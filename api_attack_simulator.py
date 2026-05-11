#!/usr/bin/env python3
"""
api-attack-simulator
====================
A free, open-source CLI tool for simulating API attack patterns against
your own endpoints in a development/staging environment.

Part of the Alfasentinel open-source toolkit.
GitHub: github.com/alfasentinel/api-attack-simulator

This is a LEGITIMATE SECURITY TESTING TOOL — for use against your own APIs
in development or staging environments only. See README for usage policy.

Install: pip install api-attack-simulator
Run:     api-attack-sim --help
"""

import argparse
import time
import random
import json
import sys
import threading
from datetime import datetime
from typing import Optional

try:
    import requests
except ImportError:
    print("ERROR: 'requests' not installed. Run: pip install requests")
    sys.exit(1)


BANNER = """
╔══════════════════════════════════════════════════════════╗
║          api-attack-simulator by Alfasentinel            ║
║      Test your API defenses — on your own endpoints      ║
╚══════════════════════════════════════════════════════════╝
"""

DISCLAIMER = """
⚠️  IMPORTANT: This tool is for testing your OWN APIs in development/staging.
    Using this against APIs you don't own is illegal and unethical.
    By continuing, you confirm this is your own API.
"""


class AttackSimulator:
    def __init__(self, base_url: str, headers: dict = None, verbose: bool = False):
        self.base_url = base_url.rstrip("/")
        self.headers = headers or {"Content-Type": "application/json"}
        self.verbose = verbose
        self.results = []

    def log(self, msg: str, level: str = "INFO"):
        ts = datetime.now().strftime("%H:%M:%S")
        color = {"INFO": "\033[0m", "WARN": "\033[33m", "OK": "\033[32m", "FAIL": "\033[31m"}.get(level, "\033[0m")
        print(f"{color}[{ts}] [{level}] {msg}\033[0m")

    def record(self, attack_type: str, endpoint: str, result: str, status_code: int = None):
        self.results.append({
            "attack": attack_type,
            "endpoint": endpoint,
            "result": result,
            "status": status_code,
            "time": datetime.now().isoformat()
        })

    # ─── ATTACK 1: Credential Stuffing / Brute Force ─────────────────────────

    def simulate_brute_force(
        self,
        auth_endpoint: str = "/api/v1/auth/login",
        num_attempts: int = 50,
        delay_ms: int = 200,
        distributed: bool = False
    ):
        """
        Simulates a brute force / credential stuffing attack on an auth endpoint.
        Tests whether your BruteForceDetector fires before significant attempts.

        distributed=True simulates requests coming from multiple IPs by rotating
        user agent strings (actual IP distribution not possible from one machine).
        """
        print(f"\n{'─'*55}")
        print("ATTACK 1: Brute Force / Credential Stuffing")
        print(f"  Target: {auth_endpoint}")
        print(f"  Attempts: {num_attempts} | Delay: {delay_ms}ms | Distributed: {distributed}")
        print(f"{'─'*55}")

        user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0",
            "python-requests/2.31.0",
            "curl/7.88.1",
        ]

        fake_credentials = [
            {"email": f"user{i}@example.com", "password": f"Password{i}!"} for i in range(num_attempts)
        ]

        detected = False
        for i, creds in enumerate(fake_credentials):
            hdrs = dict(self.headers)
            if distributed:
                hdrs["User-Agent"] = random.choice(user_agents)

            try:
                resp = requests.post(
                    f"{self.base_url}{auth_endpoint}",
                    json=creds,
                    headers=hdrs,
                    timeout=5
                )
                status = resp.status_code

                if status == 429:
                    self.log(f"Attempt {i+1}: RATE LIMITED (429) — basic rate limiting triggered", "WARN")
                    detected = True
                    break
                elif status == 403:
                    self.log(f"Attempt {i+1}: BLOCKED (403) — detection triggered!", "OK")
                    detected = True
                    break
                else:
                    if self.verbose:
                        self.log(f"Attempt {i+1}: {status} — continuing")

                self.record("brute_force", auth_endpoint, str(status), status)

            except requests.exceptions.ConnectionError:
                self.log(f"Connection refused at attempt {i+1} — endpoint may not exist", "FAIL")
                break

            time.sleep(delay_ms / 1000)

        if not detected:
            self.log(f"⚠️  Completed {num_attempts} attempts WITHOUT detection. Consider reviewing your auth endpoint monitoring.", "WARN")
        else:
            self.log(f"✓ Detection triggered at attempt {i+1}.", "OK")

        return detected

    # ─── ATTACK 2: BOLA / IDOR ───────────────────────────────────────────────

    def simulate_bola(
        self,
        resource_endpoint: str = "/api/v1/users/{id}",
        start_id: int = 1000,
        num_ids: int = 50,
        auth_token: str = None,
        delay_ms: int = 300
    ):
        """
        Simulates a BOLA (Broken Object Level Authorization) / IDOR attack.
        Sequentially accesses resource IDs that don't belong to the authenticated user.

        Provide auth_token to simulate an authenticated session making the requests.
        """
        print(f"\n{'─'*55}")
        print("ATTACK 2: BOLA / IDOR — Sequential Object Enumeration")
        print(f"  Template: {resource_endpoint}")
        print(f"  IDs: {start_id} → {start_id + num_ids}")
        print(f"{'─'*55}")

        hdrs = dict(self.headers)
        if auth_token:
            hdrs["Authorization"] = f"Bearer {auth_token}"

        detected = False
        successes = 0

        for i, obj_id in enumerate(range(start_id, start_id + num_ids)):
            endpoint = resource_endpoint.replace("{id}", str(obj_id))

            try:
                resp = requests.get(
                    f"{self.base_url}{endpoint}",
                    headers=hdrs,
                    timeout=5
                )
                status = resp.status_code

                if status == 200:
                    successes += 1
                    if self.verbose:
                        self.log(f"ID {obj_id}: 200 OK — data returned", "WARN")
                elif status in (403, 429):
                    self.log(f"ID {obj_id}: {status} — detection triggered at attempt {i+1}!", "OK")
                    detected = True
                    break

                self.record("bola", endpoint, str(status), status)

            except requests.exceptions.ConnectionError:
                self.log(f"Connection error at ID {obj_id}", "FAIL")
                break

            time.sleep(delay_ms / 1000)

        print(f"\n  Summary: {successes} successful 200 responses before {'detection' if detected else 'end of test'}")
        if not detected and successes > 0:
            self.log(f"⚠️  {successes} objects accessible without authorization check. BOLA vulnerability likely present.", "WARN")
        elif detected:
            self.log(f"✓ BOLA pattern detected — monitoring is active.", "OK")

        return detected

    # ─── ATTACK 3: Shadow API Discovery ──────────────────────────────────────

    def simulate_shadow_api_discovery(
        self,
        wordlist: Optional[list] = None,
        delay_ms: int = 100
    ):
        """
        Probes common shadow API paths — paths that might exist but aren't documented.
        Simulates attacker reconnaissance on your API surface.
        """
        if wordlist is None:
            wordlist = [
                "/api/v1/debug", "/api/v1/admin", "/api/v1/internal",
                "/api/v2/users", "/api/v0/test", "/api/v1/export",
                "/debug", "/admin", "/internal/status",
                "/api/v1/users/export", "/api/v1/admin/users",
                "/api/v1/config", "/api/v1/health/debug",
                "/api/v1/logs", "/api/v1/metrics",
                "/.env", "/api/swagger.json", "/api/openapi.json",
                "/api/v1/test", "/api/v1/backup",
            ]

        print(f"\n{'─'*55}")
        print("ATTACK 3: Shadow API Discovery")
        print(f"  Probing {len(wordlist)} paths")
        print(f"{'─'*55}")

        found = []
        for path in wordlist:
            try:
                resp = requests.get(f"{self.base_url}{path}", headers=self.headers, timeout=3)
                if resp.status_code not in (404, 405):
                    self.log(f"FOUND: {path} → {resp.status_code}", "WARN")
                    found.append({"path": path, "status": resp.status_code})
                    self.record("shadow_api", path, f"accessible ({resp.status_code})", resp.status_code)
                else:
                    if self.verbose:
                        self.log(f"  {path}: {resp.status_code}", "INFO")
            except requests.exceptions.ConnectionError:
                pass
            except requests.exceptions.Timeout:
                pass
            time.sleep(delay_ms / 1000)

        print(f"\n  Summary: {len(found)} potentially accessible shadow paths found")
        for item in found:
            print(f"    → {item['path']} ({item['status']})")
        if not found:
            self.log("No shadow paths found — or all redirected to 404.", "OK")

        return found

    # ─── ATTACK 4: Rate Spike ─────────────────────────────────────────────────

    def simulate_rate_spike(
        self,
        endpoint: str = "/api/v1/data",
        requests_per_second: int = 50,
        duration_seconds: int = 10
    ):
        """
        Simulates a sudden traffic spike to detect if baseline monitoring triggers.
        Fires requests_per_second requests for duration_seconds.
        """
        print(f"\n{'─'*55}")
        print("ATTACK 4: Rate Spike Simulation")
        print(f"  Target: {endpoint}")
        print(f"  Rate: {requests_per_second} req/s for {duration_seconds}s ({requests_per_second * duration_seconds} total)")
        print(f"{'─'*55}")

        total = requests_per_second * duration_seconds
        status_counts = {}
        lock = threading.Lock()

        def fire():
            try:
                resp = requests.get(f"{self.base_url}{endpoint}", headers=self.headers, timeout=2)
                with lock:
                    status_counts[resp.status_code] = status_counts.get(resp.status_code, 0) + 1
            except Exception:
                with lock:
                    status_counts["error"] = status_counts.get("error", 0) + 1

        delay = 1.0 / requests_per_second
        start = time.time()
        threads = []
        for _ in range(total):
            t = threading.Thread(target=fire)
            t.start()
            threads.append(t)
            time.sleep(delay)

        for t in threads:
            t.join(timeout=5)

        print(f"\n  Completed in {time.time() - start:.1f}s")
        print(f"  Status code distribution: {json.dumps(status_counts)}")
        detected = 429 in status_counts or 403 in status_counts
        if detected:
            self.log("Rate limiting / spike detection triggered.", "OK")
        else:
            self.log("No rate spike detection triggered — review your monitoring thresholds.", "WARN")
        return detected

    # ─── REPORT ───────────────────────────────────────────────────────────────

    def print_report(self):
        print(f"\n{'═'*55}")
        print("SIMULATION COMPLETE — SUMMARY REPORT")
        print(f"{'═'*55}")
        if not self.results:
            print("No results recorded.")
            return

        by_attack = {}
        for r in self.results:
            by_attack.setdefault(r["attack"], []).append(r)

        for attack, records in by_attack.items():
            statuses = [str(r["status"]) for r in records]
            print(f"\n{attack.upper()}")
            print(f"  Total requests: {len(records)}")
            print(f"  Status distribution: {dict((s, statuses.count(s)) for s in set(statuses))}")

        print(f"\nFull log: {len(self.results)} events recorded.")
        print("→ Run against ApiSentinel to see what gets detected: apisentinel.io")
        print(f"{'═'*55}\n")


# ─── CLI ─────────────────────────────────────────────────────────────────────

def main():
    print(BANNER)
    print(DISCLAIMER)

    parser = argparse.ArgumentParser(
        description="Simulate API attacks against your own staging/dev endpoints",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  api-attack-sim --url http://localhost:5000 --all
  api-attack-sim --url http://localhost:5000 --attack bola --endpoint /api/v1/users/{id}
  api-attack-sim --url http://localhost:5000 --attack brute --endpoint /api/auth/login --attempts 100
  api-attack-sim --url http://localhost:5000 --attack shadow
  api-attack-sim --url http://localhost:5000 --attack spike --endpoint /api/data --rate 100
        """
    )

    parser.add_argument("--url", required=True, help="Base URL of your API (e.g. http://localhost:5000)")
    parser.add_argument("--attack", choices=["brute", "bola", "shadow", "spike", "all"], default="all")
    parser.add_argument("--endpoint", help="Target endpoint (default varies by attack)")
    parser.add_argument("--attempts", type=int, default=50, help="Number of attempts for brute force (default: 50)")
    parser.add_argument("--start-id", type=int, default=1000, help="Starting object ID for BOLA simulation")
    parser.add_argument("--auth-token", help="Bearer token for authenticated BOLA simulation")
    parser.add_argument("--rate", type=int, default=50, help="Requests per second for spike simulation")
    parser.add_argument("--duration", type=int, default=10, help="Duration in seconds for spike simulation")
    parser.add_argument("--delay", type=int, default=200, help="Delay between requests in ms")
    parser.add_argument("--verbose", action="store_true", help="Show all request results")
    parser.add_argument("--distributed", action="store_true", help="Rotate user agents (simulates distributed source)")
    parser.add_argument("--header", action="append", dest="headers", metavar="KEY:VALUE", help="Add request header")
    parser.add_argument("--confirm", action="store_true", help="Skip the safety prompt")

    args = parser.parse_args()

    if not args.confirm:
        confirm = input("\nConfirm this is YOUR API and you have permission to test it. Type YES to continue: ")
        if confirm.strip().upper() != "YES":
            print("Aborted.")
            sys.exit(0)

    hdrs = {"Content-Type": "application/json"}
    if args.headers:
        for h in args.headers:
            k, v = h.split(":", 1)
            hdrs[k.strip()] = v.strip()

    sim = AttackSimulator(args.url, headers=hdrs, verbose=args.verbose)

    if args.attack in ("brute", "all"):
        ep = args.endpoint or "/api/v1/auth/login"
        sim.simulate_brute_force(ep, args.attempts, args.delay, args.distributed)

    if args.attack in ("bola", "all"):
        ep = args.endpoint or "/api/v1/users/{id}"
        sim.simulate_bola(ep, args.start_id, 50, args.auth_token, args.delay)

    if args.attack in ("shadow", "all"):
        sim.simulate_shadow_api_discovery(delay_ms=args.delay)

    if args.attack in ("spike", "all"):
        ep = args.endpoint or "/api/v1/data"
        sim.simulate_rate_spike(ep, args.rate, args.duration)

    sim.print_report()


if __name__ == "__main__":
    main()
