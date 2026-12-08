# SubSentinel v2.0 🔍🚨

**SubSentinel** is a Python-based attack-surface reconnaissance, continuous subdomain diff-monitoring, and concurrent path/directory fuzzing tool built for penetration testers, bug bounty hunters, and security researchers.

## Key Features
- **Multi-Source Passive Enumeration:** Aggregates subdomains from `crt.sh`, `HackerTarget`, `AlienVault OTX`, and `CertSpotter`.
- **Live DNS Resolution:** Validates discovered subdomains using multi-threaded DNS resolution (`socket.gethostbyname`).
- **Continuous State Tracking & Diffing:** Compares current findings against `known_subdomains.json` to isolate newly exposed subdomains.
- **Gobuster-Style Path Fuzzing:** Probes common or custom wordlist paths concurrently (`ThreadPoolExecutor`) with status code, response size, and redirect reporting.
- **Automated Reporting & Alerts:** Exports structured Markdown reports (`recon_<domain>.md`) and supports optional Telegram alerts.

## Installation & Usage

```bash
git clone [https://github.com/mohammed-aljedi/SubSentinel.git](https://github.com/mohammed-aljedi/SubSentinel.git)
cd SubSentinel
pip install -r requirements.txt

# Interactive mode (prompts for target domain and optional fuzzing)
python subsentinel.py

# Target specific domain + run path fuzzing
python subsentinel.py -d example.com --fuzz

# Use a custom wordlist and custom thread count
python subsentinel.py -d example.com --fuzz -w wordlist.txt -t 30
