#!/usr/bin/env python3
"""
SubSentinel v2.0: Interactive Attack-Surface Recon, Diff Monitor & Path Fuzzer
Author: Mohammed Rami Aljedi
Disclaimer: For authorized penetration testing, bug bounty programs, and educational use only.
"""

import os
import re
import json
import socket
import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests

requests.packages.urllib3.disable_warnings()

STATE_FILE = "known_subdomains.json"

DEFAULT_WORDLIST = [
    "admin", "administrator", "login", "signin", "signup", "register",
    "dashboard", "panel", "cpanel", "webmail", "mail", "api", "v1", "v2",
    "graphql", "swagger", "docs", "status", "health", "metrics",
    "backup", "backups", "db", "database", "dump", "old", "test", "dev",
    "staging", "beta", "internal", "portal", "console", "config",
    "robots.txt", "sitemap.xml", ".env", ".git/HEAD", ".well-known/security.txt"
]


def load_state() -> dict:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def save_state(state: dict):
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)


def clean_domain_input(raw: str) -> str:
    raw = raw.strip().lower()
    raw = re.sub(r"^https?://", "", raw)
    raw = raw.split("/")[0].split(":")[0]
    return raw.lstrip("*.")


def is_valid_sub(sub: str, root: str) -> bool:
    if not sub or "@" in sub or "*" in sub or " " in sub:
        return False
    return sub == root or sub.endswith("." + root)


# ---------------- PASSIVE SUBDOMAIN SOURCES ----------------

def from_crtsh(domain: str) -> set:
    found = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        r = requests.get(url, timeout=15)
        if r.status_code == 200:
            for item in r.json():
                for line in str(item.get("name_value", "")).splitlines():
                    sub = clean_domain_input(line)
                    if is_valid_sub(sub, domain):
                        found.add(sub)
    except Exception as e:
        print(f"    [!] crt.sh: {e}")
    return found


def from_hackertarget(domain: str) -> set:
    found = set()
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    try:
        r = requests.get(url, timeout=15)
        if r.status_code == 200 and "API count exceeded" not in r.text and "error" not in r.text.lower():
            for line in r.text.splitlines():
                host = clean_domain_input(line.split(",")[0])
                if is_valid_sub(host, domain):
                    found.add(host)
    except Exception as e:
        print(f"    [!] HackerTarget: {e}")
    return found


def from_alienvault_otx(domain: str) -> set:
    found = set()
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns"
    try:
        r = requests.get(url, timeout=15)
        if r.status_code == 200:
            for rec in r.json().get("passive_dns", []):
                host = clean_domain_input(rec.get("hostname", ""))
                if is_valid_sub(host, domain):
                    found.add(host)
    except Exception as e:
        print(f"    [!] AlienVault OTX: {e}")
    return found


def from_certspotter(domain: str) -> set:
    found = set()
    url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
    try:
        r = requests.get(url, timeout=15)
        if r.status_code == 200:
            for cert in r.json():
                for name in cert.get("dns_names", []):
                    host = clean_domain_input(name)
                    if is_valid_sub(host, domain):
                        found.add(host)
    except Exception as e:
        print(f"    [!] CertSpotter: {e}")
    return found


def resolve_subdomain(sub: str):
    try:
        ip = socket.gethostbyname(sub)
        return sub, ip
    except socket.gaierror:
        return sub, None


def enumerate_subdomains(domain: str, threads: int = 20):
    print(f"\n[*] Running multi-source passive enumeration for: {domain}")
    s1 = from_crtsh(domain)
    print(f"    [+] crt.sh        -> {len(s1)} found")
    s2 = from_hackertarget(domain)
    print(f"    [+] HackerTarget  -> {len(s2)} found")
    s3 = from_alienvault_otx(domain)
    print(f"    [+] AlienVault OTX-> {len(s3)} found")
    s4 = from_certspotter(domain)
    print(f"    [+] CertSpotter   -> {len(s4)} found")

    all_subs = sorted(s1 | s2 | s3 | s4)
    print(f"[*] Total unique subdomains collected: {len(all_subs)}")

    resolved = {}
    if all_subs:
        print(f"[*] Resolving DNS records ({threads} threads)...")
        with ThreadPoolExecutor(max_workers=threads) as pool:
            futures = [pool.submit(resolve_subdomain, sub) for sub in all_subs]
            for fut in as_completed(futures):
                sub, ip = fut.result()
                if ip:
                    resolved[sub] = ip

    print(f"[+] Live DNS-resolved subdomains: {len(resolved)}/{len(all_subs)}")
    return all_subs, resolved


# ---------------- GOBUSTER-STYLE PATH FUZZER ----------------

def load_wordlist(wordlist_path: str = "") -> list:
    if wordlist_path and os.path.exists(wordlist_path):
        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
            words = [w.strip().lstrip("/") for w in f if w.strip() and not w.startswith("#")]
        return words or DEFAULT_WORDLIST
    return DEFAULT_WORDLIST


def probe_path(base_url: str, word: str, timeout: float = 4.0):
    url = f"{base_url.rstrip('/')}/{word}"
    try:
        r = requests.get(url, timeout=timeout, verify=False, allow_redirects=False)
        if r.status_code != 404:
            return {
                "path": f"/{word}",
                "status": r.status_code,
                "size": len(r.content),
                "redirect": r.headers.get("Location", "")
            }
    except requests.RequestException:
        pass
    return None


def fuzz_directories(domain: str, wordlist: list, threads: int = 20):
    base_url = f"https://{domain}"
    # Fallback to http if https fails to connect
    try:
        requests.get(base_url, timeout=4, verify=False, allow_redirects=False)
    except requests.RequestException:
        base_url = f"http://{domain}"

    print(f"\n[*] Starting directory/path fuzzing on {base_url} ({len(wordlist)} words, {threads} threads)...")
    hits = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(probe_path, base_url, w) for w in wordlist]
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                hits.append(res)
                extra = f" -> {res['redirect']}" if res["redirect"] else ""
                print(f"    [+] {res['status']} | {res['size']:6d} B | {res['path']}{extra}")

    hits.sort(key=lambda x: (x["status"], x["path"]))
    print(f"[+] Fuzzing finished. Interesting responses: {len(hits)}")
    return base_url, hits


# ---------------- TELEGRAM & MARKDOWN REPORT ----------------

def send_telegram_alert(bot_token: str, chat_id: str, domain: str, new_subs: list, fuzz_hits: list):
    if not bot_token or not chat_id:
        return
    parts = [f"🚨 *SubSentinel v2 Report: `{domain}`*"]
    if new_subs:
        preview = "\n".join(f"• `{s}`" for s in new_subs[:15])
        parts.append(f"🆕 *New Subdomains ({len(new_subs)}):*\n{preview}")
    if fuzz_hits:
        f_preview = "\n".join(f"• `{h['path']}` ({h['status']} | {h['size']}B)" for h in fuzz_hits[:15])
        parts.append(f"📂 *Fuzz Hits ({len(fuzz_hits)}):*\n{f_preview}")

    if len(parts) == 1:
        return

    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    try:
        requests.post(
            url,
            json={"chat_id": chat_id, "text": "\n\n".join(parts), "parse_mode": "Markdown"},
            timeout=10,
        )
    except Exception as e:
        print(f"[!] Telegram alert error: {e}")


def save_markdown_report(domain: str, all_subs: list, new_subs: list, resolved: dict, base_url: str, fuzz_hits: list):
    filename = f"recon_{domain.replace('.', '_')}.md"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        f"# SubSentinel Recon Report: `{domain}`",
        f"- **Generated:** {now}",
        f"- **Total Unique Subdomains:** {len(all_subs)}",
        f"- **New Subdomains (vs previous run):** {len(new_subs)}",
        f"- **Live DNS-Resolved Subdomains:** {len(resolved)}",
        "\n## 1. Live Resolved Subdomains",
    ]
    if resolved:
        lines.append("| Subdomain | IP Address | Status |")
        lines.append("| :--- | :--- | :--- |")
        for sub, ip in sorted(resolved.items()):
            tag = "NEW" if sub in new_subs else "Known"
            lines.append(f"| `{sub}` | `{ip}` | {tag} |")
    else:
        lines.append("No DNS-resolved subdomains found.")

    lines.append("\n## 2. Directory & Path Fuzzing Results")
    if fuzz_hits:
        lines.append(f"- **Base URL Tested:** `{base_url}`")
        lines.append("| Path | Status | Size (Bytes) | Redirect |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for h in fuzz_hits:
            lines.append(f"| `{h['path']}` | {h['status']} | {h['size']} | `{h['redirect']}` |")
    else:
        lines.append("Path fuzzing was not run or returned no non-404 paths.")

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"[✔] Markdown report saved to: {filename}")


def main():
    parser = argparse.ArgumentParser(description="SubSentinel v2.0 - Target Recon, Diff & Fuzzer")
    parser.add_argument("-d", "--domain", help="Target root domain (if omitted, you will be prompted)")
    parser.add_argument("--fuzz", action="store_true", help="Run Gobuster-style directory/path fuzzing")
    parser.add_argument("-w", "--wordlist", default="", help="Custom wordlist file path")
    parser.add_argument("-t", "--threads", type=int, default=20, help="Number of worker threads (default: 20)")
    parser.add_argument("--token", default=os.getenv("TG_BOT_TOKEN", ""), help="Telegram Bot Token")
    parser.add_argument("--chat-id", default=os.getenv("TG_CHAT_ID", ""), help="Telegram Chat ID")
    args = parser.parse_args()

    domain = clean_domain_input(args.domain) if args.domain else ""
    if not domain:
        user_in = input("[?] Enter target domain to enumerate (e.g., example.com): ")
        domain = clean_domain_input(user_in)

    if not domain or "." not in domain:
        print("[!] Invalid domain provided.")
        return

    run_fuzz = args.fuzz
    if not args.domain and not args.fuzz:
        ans = input("[?] Do you also want to run path/directory fuzzing (Gobuster-style)? [y/N]: ").strip().lower()
        run_fuzz = ans in ("y", "yes")

    state = load_state()
    previous = set(state.get(domain, []))

    all_subs, resolved = enumerate_subdomains(domain, threads=args.threads)
    new_subs = sorted(set(all_subs) - previous)

    if new_subs:
        print(f"[+] {len(new_subs)} NEW subdomain(s) detected compared to previous state:")
        for s in new_subs[:25]:
            print(f"    -> {s}")
    else:
        print(f"[-] No new subdomains since last run (Previous count: {len(previous)}).")

    state[domain] = sorted(previous | set(all_subs))
    save_state(state)

    fuzz_hits = []
    base_url = f"https://{domain}"
    if run_fuzz:
        wordlist = load_wordlist(args.wordlist)
        base_url, fuzz_hits = fuzz_directories(domain, wordlist, threads=args.threads)

    send_telegram_alert(args.token, args.chat_id, domain, new_subs, fuzz_hits)
    save_markdown_report(domain, all_subs, new_subs, resolved, base_url, fuzz_hits)


if __name__ == "__main__":
    main()
