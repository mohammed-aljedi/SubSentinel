#!/usr/bin/env python3
"""
==============================================================================
  SubSentinel v2.1 — Attack-Surface Recon, Subdomain Diff Monitor & Fuzzer
  Developed by : Eng.Mohammed aljedi
  Role         : Cybersecurity Engineer | Offensive Security Researcher
  Disclaimer   : Authorized security testing & educational use only.
==============================================================================
"""

import os
import re
import json
import html
import socket
import argparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests

requests.packages.urllib3.disable_warnings()

AUTHOR_NAME = "Eng.Mohammed aljedi"
AUTHOR_UPPER = "ENG.MOHAMMED ALJEDI"
STATE_FILE = "known_subdomains.json"

DEFAULT_WORDLIST = [
    "admin", "administrator", "login", "signin", "signup", "register",
    "dashboard", "panel", "cpanel", "webmail", "mail", "api", "v1", "v2",
    "graphql", "swagger", "docs", "status", "health", "metrics",
    "backup", "backups", "db", "database", "dump", "old", "test", "dev",
    "staging", "beta", "internal", "portal", "console", "config",
    "robots.txt", "sitemap.xml", ".env", ".git/HEAD", ".well-known/security.txt"
]


def print_banner():
    banner = f"""
╔════════════════════════════════════════════════════════════════════════════╗
║                                                                            ║
║   ███████╗██╗   ██╗██████╗ ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗║
║   ██╔════╝██║   ██║██╔══██╗██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║║
║   ███████╗██║   ██║██████╔╝███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║║
║   ╚════██║██║   ██║██╔══██╗╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║║
║   ███████║╚██████╔╝██████╔╝███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║║
║   ╚══════╝ ╚═════╝ ╚═════╝ ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝║
║                                                                            ║
║              [ ATTACK-SURFACE RECON • DIFF MONITOR • FUZZER ]              ║
║                                                                            ║
║         >>>   CREATED & MAINTAINED BY : {AUTHOR_UPPER:<33}<<<         ║
║                                                                            ║
╚════════════════════════════════════════════════════════════════════════════╝
"""
    print(banner)
    print(f"[★] Operator / Author: {AUTHOR_NAME} (SubSentinel v2.1)\n")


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
        r = requests.get(url, timeout=20)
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


def from_subdomain_center(domain: str) -> set:
    found = set()
    url = f"https://api.subdomain.center/?domain={domain}"
    try:
        r = requests.get(url, timeout=25)
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                for name in data:
                    if isinstance(name, str):
                        host = clean_domain_input(name)
                        if is_valid_sub(host, domain):
                            found.add(host)
    except Exception as e:
        print(f"    [!] subdomain.center: {e}")
    return found


def from_rapiddns(domain: str) -> set:
    found = set()
    url = f"https://rapiddns.io/subdomain/{domain}?full=1"
    headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"}
    try:
        r = requests.get(url, timeout=20, headers=headers)
        if r.status_code == 200:
            pattern = r"([a-zA-Z0-9._-]+\." + re.escape(domain) + r")"
            for m in re.findall(pattern, r.text):
                host = clean_domain_input(m)
                if is_valid_sub(host, domain):
                    found.add(host)
    except Exception as e:
        print(f"    [!] rapiddns: {e}")
    return found


def resolve_subdomain(sub: str):
    try:
        ip = socket.gethostbyname(sub)
        return sub, ip
    except socket.gaierror:
        return sub, None


def enumerate_subdomains(domain: str, threads: int = 20):
    print(f"[*] Running multi-source passive enumeration for: {domain}")

    sources = [
        ("crt.sh",         from_crtsh),
        ("HackerTarget",   from_hackertarget),
        ("AlienVault OTX", from_alienvault_otx),
        ("CertSpotter",    from_certspotter),
        ("subdomain.ctr",  from_subdomain_center),
        ("rapiddns.io",    from_rapiddns),
    ]

    all_subs_set = set()
    with ThreadPoolExecutor(max_workers=len(sources)) as pool:
        futures = {pool.submit(fn, domain): name for name, fn in sources}
        results = {}
        for fut in as_completed(futures):
            name = futures[fut]
            try:
                res = fut.result()
            except Exception as e:
                print(f"    [!] {name}: {e}")
                res = set()
            results[name] = res
            print(f"    [+] {name:<15} -> {len(res)} found")
            all_subs_set |= res

    all_subs = sorted(all_subs_set)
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


# ---------------- TELEGRAM (CHUNKED HTML) & REPORTS ----------------

def _tg_send_message(bot_token: str, chat_id: str, text: str):
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    try:
        r = requests.post(url, json=payload, timeout=20)
        if r.status_code != 200:
            print(f"[!] Telegram send failed: HTTP {r.status_code} - {r.text[:200]}")
    except Exception as e:
        print(f"[!] Telegram send failed: {e}")


def _send_chunked(bot_token: str, chat_id: str, header: str, items: list, max_len: int = 3900):
    chunk = header + "\n"
    for item in items:
        line = f"• <code>{html.escape(str(item))}</code>\n"
        if len(chunk) + len(line) > max_len:
            _tg_send_message(bot_token, chat_id, chunk.rstrip())
            chunk = ""
        chunk += line
    if chunk.strip():
        _tg_send_message(bot_token, chat_id, chunk.rstrip())


def send_telegram_alert(bot_token: str, chat_id: str, domain: str, new_subs: list, fuzz_hits: list):
    if not bot_token or not chat_id:
        return

    header = (
        f"<b>🚨 SubSentinel v2 Report: <code>{html.escape(domain)}</code></b>\n"
        f"<b>👤 Developed by:</b> <b>{html.escape(AUTHOR_NAME)}</b>"
    )

    summary = header + f"\n\n<b>🆕 New Subdomains:</b> {len(new_subs)}"
    if fuzz_hits:
        summary += f"\n<b>🔍 Fuzz Hits:</b> {len(fuzz_hits)}"
    _tg_send_message(bot_token, chat_id, summary)

    if new_subs:
        _send_chunked(bot_token, chat_id, "<b>🆕 New Subdomains:</b>", new_subs)

    if fuzz_hits:
        fuzz_lines = [
            f"{h['path']} [{h['status']}] {h['size']}B" + (f" -> {h['redirect']}" if h.get("redirect") else "")
            for h in fuzz_hits
        ]
        _send_chunked(bot_token, chat_id, "<b>🔍 Fuzz Hits:</b>", fuzz_lines)


def save_reports(domain: str, all_subs: list, new_subs: list, resolved: dict, base_url: str, fuzz_hits: list):
    base_name = f"recon_{domain.replace('.', '_')}"
    md_file = f"{base_name}.md"
    html_file = f"{base_name}.html"
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    md_lines = [
        f"# SubSentinel Recon Report: `{domain}`",
        f"- **Developed By:** **{AUTHOR_NAME}**",
        f"- **Generated:** {now}",
        f"- **Total Unique Subdomains:** {len(all_subs)}",
        f"- **New Subdomains (vs previous run):** {len(new_subs)}",
        f"- **Live DNS-Resolved Subdomains:** {len(resolved)}",
        "\n## 1. New Subdomains (Full List)",
    ]
    if new_subs:
        for sub in new_subs:
            md_lines.append(f"- `{sub}`")
    else:
        md_lines.append("No new subdomains since last run.")

    md_lines.append("\n## 2. Live Resolved Subdomains")
    if resolved:
        md_lines.extend(["| Subdomain | IP Address | Status |", "| :--- | :--- | :--- |"])
        for sub, ip in sorted(resolved.items()):
            tag = "NEW" if sub in new_subs else "Known"
            md_lines.append(f"| `{sub}` | `{ip}` | {tag} |")
    else:
        md_lines.append("No DNS-resolved subdomains found.")

    md_lines.append("\n## 3. Directory & Path Fuzzing Results")
    if fuzz_hits:
        md_lines.extend([
            f"- **Base URL Tested:** `{base_url}`",
            "| Path | Status | Size (Bytes) | Redirect |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for h in fuzz_hits:
            md_lines.append(f"| `{h['path']}` | {h['status']} | {h['size']} | `{h['redirect']}` |")
    else:
        md_lines.append("Path fuzzing was not run or returned no non-404 paths.")

    with open(md_file, "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines))

    sub_rows = "".join(
        f"<tr><td>{html.escape(sub)}</td><td>{html.escape(ip)}</td><td>{'NEW' if sub in new_subs else 'Known'}</td></tr>"
        for sub, ip in sorted(resolved.items())
    ) or "<tr><td colspan='3'>No DNS-resolved subdomains found.</td></tr>"

    fuzz_rows = "".join(
        f"<tr><td>{html.escape(h['path'])}</td><td>{h['status']}</td><td>{h['size']}</td><td>{html.escape(h['redirect'])}</td></tr>"
        for h in fuzz_hits
    ) or "<tr><td colspan='4'>No fuzzing results recorded.</td></tr>"

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SubSentinel Report - {html.escape(domain)}</title>
<style>
  body {{ font-family: Arial, sans-serif; background: #0f172a; color: #e2e8f0; margin: 30px; }}
  h1, h2 {{ color: #38bdf8; }}
  .banner {{ background: linear-gradient(90deg, #0284c7, #1d4ed8); color: #ffffff; padding: 14px 20px; border-radius: 8px; margin-bottom: 18px; font-weight: bold; }}
  .meta {{ background: #1e293b; padding: 15px; border-radius: 8px; margin-bottom: 20px; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 25px; background: #1e293b; }}
  th, td {{ border: 1px solid #334155; padding: 8px 12px; text-align: left; }}
  th {{ background: #0284c7; color: #fff; }}
</style>
</head>
<body>
  <div class="banner">SUBSENTINEL v2.1 — DEVELOPED BY {html.escape(AUTHOR_UPPER)}</div>
  <h1>Recon Report: {html.escape(domain)}</h1>
  <div class="meta">
    <p><strong>Author:</strong> <strong>{html.escape(AUTHOR_NAME)}</strong></p>
    <p><strong>Generated:</strong> {html.escape(now)}</p>
    <p><strong>Total Unique Subdomains:</strong> {len(all_subs)} | <strong>New:</strong> {len(new_subs)} | <strong>Live DNS:</strong> {len(resolved)}</p>
  </div>
  <h2>Live DNS-Resolved Subdomains</h2>
  <table>
    <thead><tr><th>Subdomain</th><th>IP Address</th><th>State</th></tr></thead>
    <tbody>{sub_rows}</tbody>
  </table>
  <h2>Directory & Path Fuzzing Results ({html.escape(base_url)})</h2>
  <table>
    <thead><tr><th>Path</th><th>Status</th><th>Size (Bytes)</th><th>Redirect</th></tr></thead>
    <tbody>{fuzz_rows}</tbody>
  </table>
</body>
</html>"""

    with open(html_file, "w", encoding="utf-8") as f:
        f.write(html_doc)

    print(f"[✔] Reports saved: {md_file} and {html_file}")


def main():
    print_banner()
    parser = argparse.ArgumentParser(description="SubSentinel v2.1 - Target Recon, Diff & Fuzzer")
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
        for s in new_subs[:100]:
            print(f"    -> {s}")
        if len(new_subs) > 100:
            print(f"    ... and {len(new_subs) - 100} more (see report / Telegram)")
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
    save_reports(domain, all_subs, new_subs, resolved, base_url, fuzz_hits)


if __name__ == "__main__":
    main()
