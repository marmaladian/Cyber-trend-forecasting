"""
Lightweight Hacker News suitability pilot for cyber-incident extraction.

Goal:
- Quickly test whether HN can provide useful incident signal for this project.
- Keep logic simple and transparent (rule-based by default, optional LLM classifier).
- Output a monthly Attack-Country matrix compatible with CSIS/Hackmageddon style.

Outputs:
1) Monthly matrix CSV: Period + {Attack}-{Country} columns.
2) Diagnostics CSV: per-story scoring and classification details.
"""

import argparse
import csv
import glob
import html
import hashlib
import os
import re
import shutil
import sys
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen
import json
import math

HN_API_BASE = "https://hacker-news.firebaseio.com/v0"
USER_AGENT = "CyberTrend-HN-Pilot/1.0"

CLASSIFICATION_MODES = ("rules", "llm", "hybrid")
LLM_PROVIDERS = ("ollama", "openrouter", "custom")
DEFAULT_OLLAMA_ENDPOINT = "http://127.0.0.1:11434/api/generate"
DEFAULT_OPENROUTER_ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"

COUNTRIES = [
    "US", "GB", "CA", "AU", "UA", "RU", "FR", "DE", "BR", "CN", "JP", "PK",
    "KP", "KR", "IN", "TW", "NL", "ES", "SE", "MX", "IR", "IL", "SA", "SY",
    "FI", "IE", "AT", "NO", "CH", "IT", "MY", "EG", "TR", "PT", "PS", "AE", "?", "ALL"
]

ATTACKS = [
    "DDoS",
    "Phishing",
    "Ransomware",
    "Password Attack",
    "SQL Injection",
    "Account Hijacking",
    "Defacement",
    "Trojan",
    "Vulnerability",
    "Zero-day",
    "Advanced persistent threat",
    "XSS",
    "Malware",
    "Data Breach",
    "Disinformation/Misinformation",
    "Targeted Attack",
    "Adware",
    "Brute Force Attack",
    "Malvertising",
    "Backdoor",
    "Botnet",
    "Cryptojacking",
    "Worms",
    "Spyware",
    "Unknown",
    "Others",
]

ATTACKS_ANNOTATED = {
    "DDoS":                        "volumetric or protocol attack overwhelming a service with traffic to cause downtime or degradation",
    "Phishing":                    "social engineering via deceptive emails, messages, or fake pages to trick a human user into surrendering credentials or installing malware",
    "Ransomware":                  "malware that encrypts victim data or systems and demands payment for decryption or non-publication",
    "Password Attack":             "targeted guessing or cracking of specific passwords, distinct from automated stuffing of leaked credential lists",
    "SQL Injection":               "exploitation of unsanitised database inputs to extract, modify, or delete data",
    "Account Hijacking":           "unauthorised takeover of an existing user or admin account, regardless of the initial access method",
    "Defacement":                  "unauthorised alteration of the visible content of a website or public-facing system",
    "Trojan":                      "malicious code disguised as or bundled with legitimate software to gain covert access",
    "Vulnerability":               "exploitation of a known software or hardware flaw (with a CVE or named bug) that does not qualify as a zero-day",
    "Zero-day":                    "exploitation of a previously unknown or unpatched vulnerability with no available fix at the time of attack",
    "Advanced persistent threat":  "long-term, targeted intrusion campaign by a sophisticated actor (often nation-state) maintaining covert access over time",
    "XSS":                         "injection of malicious scripts into web pages viewed by other users to steal data or hijack sessions",
    "Malware":                     "malicious software causing harm that does not fit a more specific category (ransomware, trojan, spyware, etc.)",
    "Data Breach":                 "unauthorised access to and exfiltration or exposure of sensitive, private, or confidential data",
    "Disinformation/Misinformation": "deliberate creation or amplification of false information to deceive, manipulate, or destabilise",
    "Targeted Attack":             "a deliberate, specific attack against a named organisation or individual where the method is unclear or does not fit another category",
    "Adware":                      "software that displays unwanted advertisements, often bundled with free software without clear consent",
    "Brute Force Attack":          "automated, exhaustive trial of credential combinations or keys without using a pre-existing leaked list",
    "Malvertising":                "injection of malicious code into legitimate advertising networks to infect users via ad content",
    "Backdoor":                    "covert mechanism installed on a system to allow persistent unauthorised remote access, bypassing normal authentication",
    "Botnet":                      "network of compromised machines coordinated by an attacker for spam, DDoS, fraud, or other large-scale malicious activity",
    "Cryptojacking":               "unauthorised use of a victim's computing resources to mine cryptocurrency",
    "Worms":                       "self-replicating malware that spreads autonomously across networks without user interaction",
    "Spyware":                     "software that covertly monitors and exfiltrates user activity, keystrokes, or communications",
    "Unknown":                     "attack method is not described or cannot be determined from the text",
    "Others":                      "attack is clearly described but does not match any category above — explain in rationale",
}

MALWARE_KEYWORDS = [
    "MALWARE", "WIPER", "TROJAN", "DROPPER", "SPYWARE", "PEGASUS", "MALVERTIS",
    "RANSOMWARE", "VIRUS", "WORM", "KEYLOG", "KEYSTROKE LOG", "MALICIOUS CODE",
    "MALICIOUS SOFTWARE", "ADWARE", "ROOTKIT", "BOT", "BACKDOOR"
]

# Broad cyber prefilter to avoid spending API calls on irrelevant stories.
CYBER_PREFILTER = [
    "cyber", "hacker", "hack", "breach", "ransomware", "malware", "ddos", "sqli",
    "sql injection", "phishing", "exploit", "cve", "vulnerability", "data leak", "infosec"
]

POSITIVE_PATTERNS = [
    (re.compile(r"\b(was|were|has been|had been)\s+(hacked|breached|compromised)\b", re.I), 2.5, "confirmed_compromise"),
    (re.compile(r"\b(data breach|data leak|records? leaked|stolen data|exfiltrat)\b", re.I), 2.2, "data_impact"),
    (re.compile(r"\b(ransomware attack|hit by ransomware|infected with ransomware)\b", re.I), 2.2, "ransomware_incident"),
    (re.compile(r"\b(ddos attack|denial of service attack|service outage due to)\b", re.I), 2.0, "disruption_incident"),
    (re.compile(r"\b(attacked|targeted|compromise(d)?|breach(ed)?)\b", re.I), 1.0, "attack_action"),
    (re.compile(r"\b(victim|affected users|customers affected|downtime|outage)\b", re.I), 1.0, "victim_impact"),
]

NEGATIVE_PATTERNS = [
    (re.compile(r"\bhow to\b", re.I), 2.0, "howto"),
    (re.compile(r"\b(tutorial|guide|walkthrough|best practices?)\b", re.I), 2.0, "tutorial"),
    (re.compile(r"\b(prevent|mitigate|protect against|hardening)\b", re.I), 1.6, "defense_advice"),
    (re.compile(r"\b(implementation details?|architecture|library|framework)\b", re.I), 1.3, "implementation_discussion"),
    (re.compile(r"\bask hn\b", re.I), 1.3, "ask_hn_discussion"),
    (re.compile(r"\bshow hn\b", re.I), 1.8, "show_hn_project"),
]

SOURCE_BOOST_DOMAINS = {
    "therecord.media", "bleepingcomputer.com", "krebsonsecurity.com", "cisa.gov",
    "reuters.com", "apnews.com", "bbc.com", "ft.com", "nytimes.com",
}

COUNTRY_PATTERNS = {
    "US": [" united states ", " usa ", " u.s. ", " american ", ".gov", ".mil"],
    "GB": [" united kingdom ", " uk ", " britain ", ".co.uk"],
    "CA": [" canada ", " canadian ", ".gc.ca"],
    "AU": [" australia ", " australian ", ".gov.au"],
    "UA": [" ukraine ", " ukrainian ", ".ua"],
    "RU": [" russia ", " russian ", ".ru"],
    "FR": [" france ", " french ", ".fr"],
    "DE": [" germany ", " german ", ".de"],
    "BR": [" brazil ", " brazilian ", ".br"],
    "CN": [" china ", " chinese ", ".cn"],
    "JP": [" japan ", " japanese ", ".jp"],
    "KR": [" south korea ", " korean ", ".kr"],
    "KP": [" north korea "],
    "IN": [" india ", " indian ", ".in"],
    "TW": [" taiwan ", ".tw"],
    "NL": [" netherlands ", " dutch ", ".nl"],
    "ES": [" spain ", " spanish ", ".es"],
    "SE": [" sweden ", " swedish ", ".se"],
    "MX": [" mexico ", " mexican ", ".mx"],
    "IR": [" iran ", " iranian ", ".ir"],
    "IL": [" israel ", " israeli ", ".il"],
    "SA": [" saudi arabia ", " saudi ", ".sa"],
    "SY": [" syria ", " syrian ", ".sy"],
    "FI": [" finland ", " finnish ", ".fi"],
    "IE": [" ireland ", " irish ", ".ie"],
    "AT": [" austria ", " austrian ", ".at"],
    "NO": [" norway ", " norwegian ", ".no"],
    "CH": [" switzerland ", " swiss ", ".ch"],
    "IT": [" italy ", " italian ", ".it"],
    "MY": [" malaysia ", " malaysian ", ".my"],
    "EG": [" egypt ", " egyptian ", ".eg"],
    "TR": [" turkey ", " turkish ", ".tr"],
    "PT": [" portugal ", " portuguese ", ".pt"],
    "PS": [" palestine ", " palestinian "],
    "AE": [" uae ", " united arab emirates ", ".ae"],
    "PK": [" pakistan ", " pakistani ", ".pk"],
}

COUNTRY_CONTEXT_TERMS = [
    " victim ", " victims ", " company ", " companies ", " users ", " customers ",
    " bank ", " banks ", " hospital ", " hospitals ", " school ", " schools ",
    " agency ", " agencies ", " firm ", " firms ", " operator ", " operators ",
    " provider ", " providers ", " organization ", " organisation ", " ministry ",
    " police ", " government ", " city ", " cities ", " state ", " states ",
    " business ", " businesses ", " retailer ", " retailers ", " insurer ", " insurers ",
]


def parse_args():
    parser = argparse.ArgumentParser(description="HN lightweight incident suitability pilot")
    parser.add_argument("--days-back", type=int, default=180, help="Lookback window in days")
    parser.add_argument("--max-items", type=int, default=0, help="Max item IDs to walk backwards; 0 means time-bounded unlimited")
    parser.add_argument("--batch-size", type=int, default=100, help="Number of story IDs to process per batch")
    parser.add_argument("--max-comments", type=int, default=20, help="Max top-level comments to fetch per story")
    parser.add_argument("--min-score", type=float, default=2.0, help="Incident acceptance score threshold")
    parser.add_argument("--timeout", type=float, default=15.0, help="HTTP timeout seconds")
    parser.add_argument("--request-delay", type=float, default=0.0, help="Optional delay between API calls")
    parser.add_argument("--use-cache", action="store_true", help="Cache fetched HN items to disk")
    parser.add_argument("--cache-dir", default=".hn_cache", help="Directory for cached item JSON")
    parser.add_argument("--clear-cache", action="store_true", help="Clear cache directory before run")
    parser.add_argument("--refresh-candidates", action="store_true", help="Ignore cached candidate list and rebuild")
    parser.add_argument("--resume", action="store_true", help="Resume from checkpoint file")
    parser.add_argument("--reprocess-cached", action="store_true", help="Ignore checkpoint resume and rescore cached candidates from batch 1")
    parser.add_argument("--checkpoint-file", default="hn_checkpoint.json", help="Checkpoint file for resumable runs")
    parser.add_argument("--max-workers", type=int, default=6, help="Parallel workers for item fetches")
    parser.add_argument("--comment-workers", type=int, default=3, help="Parallel workers for comment fetches")
    parser.add_argument("--gather-workers", type=int, default=80, help="Parallel workers for candidate gathering")
    parser.add_argument("--prefetch-workers", type=int, default=120, help="Parallel workers for upfront prefetch")
    parser.add_argument("--output-file", default="", help="Monthly matrix output CSV")
    parser.add_argument("--diagnostics-file", default="", help="Diagnostics output CSV")
    parser.add_argument("--summary-file", default="", help="Post-run summary metrics CSV")
    parser.add_argument(
        "--classification-mode",
        choices=CLASSIFICATION_MODES,
        default="rules",
        help="Classification strategy: rules (default), llm, or hybrid",
    )
    parser.add_argument(
        "--llm-provider",
        choices=LLM_PROVIDERS,
        default="ollama",
        help="LLM provider for --classification-mode llm|hybrid",
    )
    parser.add_argument(
        "--llm-endpoint",
        default="",
        help="LLM HTTP endpoint override (provider-specific default is used when omitted)",
    )
    parser.add_argument(
        "--llm-model",
        default="qwen2.5:1.5b",
        help="Model name for LLM classification",
    )
    parser.add_argument(
        "--llm-api-key-env",
        default="OPENROUTER_API_KEY",
        help="Environment variable containing API key for openrouter/custom providers",
    )
    parser.add_argument(
        "--llm-api-key-file",
        default="",
        help="Path to a text file containing API key (preferred for local secrets)",
    )
    parser.add_argument(
        "--llm-timeout",
        type=float,
        default=30.0,
        help="Timeout in seconds for LLM HTTP calls",
    )
    parser.add_argument(
        "--llm-request-delay",
        type=float,
        default=0.0,
        help="Optional delay after each LLM request to stay under free-tier rate limits",
    )
    parser.add_argument(
        "--llm-max-chars",
        type=int,
        default=5000,
        help="Max characters sent to LLM context per story",
    )
    parser.add_argument(
        "--llm-min-confidence",
        type=float,
        default=0.60,
        help="For hybrid mode, minimum LLM confidence required to override rules",
    )
    parser.add_argument(
        "--llm-disable-early-reject",
        action="store_true",
        help="In llm/hybrid mode, disable rule-based early reject prefilter",
    )
    parser.add_argument(
        "--status-every",
        type=int,
        default=25,
        help="When --verbose is enabled, print in-batch progress every N story IDs",
    )
    parser.add_argument("--verbose", action="store_true", help="Print progress details")
    return parser.parse_args()


def fetch_json(url, timeout, retries=3):
    req = Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(retries):
        try:
            with urlopen(req, timeout=timeout) as response:
                payload = response.read().decode("utf-8")
                return json.loads(payload)
        except (HTTPError, URLError, TimeoutError, OSError, json.JSONDecodeError):
            if attempt == retries - 1:
                return None
            time.sleep(0.3 * (attempt + 1))
    return None


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def clear_directory(path):
    if os.path.isdir(path):
        shutil.rmtree(path)


def safe_read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return None


def safe_write_json(path, payload):
    parent = os.path.dirname(path)
    if parent:
        ensure_dir(parent)
    tmp_path = f"{path}.{uuid.uuid4().hex}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    os.replace(tmp_path, path)


def item_cache_path(cache_dir, item_id):
    return os.path.join(cache_dir, "items", f"{item_id}.json")


def candidate_cache_path(cache_dir, start_dt, max_items):
    marker = "none" if start_dt is None else start_dt.strftime("%Y%m%d")
    key = hashlib.md5(f"{marker}:{max_items}".encode("utf-8")).hexdigest()[:10]
    return os.path.join(cache_dir, "meta", f"candidates_{key}.json")


def load_cached_story_candidates(cache_dir, start_dt, max_items, verbose=False):
    """Load cached story IDs from exact cache key, with fallback to latest candidates_*.json."""
    if not cache_dir:
        return None

    exact_path = candidate_cache_path(cache_dir, start_dt, max_items)
    exact_payload = safe_read_json(exact_path)
    if isinstance(exact_payload, dict) and isinstance(exact_payload.get("story_ids"), list):
        story_ids = exact_payload.get("story_ids")
        if story_ids:
            if verbose:
                print(f"Loaded story candidates from cache meta: {len(story_ids)}")
            return story_ids

    meta_glob = os.path.join(cache_dir, "meta", "candidates_*.json")
    candidates_files = glob.glob(meta_glob)
    if not candidates_files:
        return None

    latest_file = max(candidates_files, key=os.path.getmtime)
    latest_payload = safe_read_json(latest_file)
    if isinstance(latest_payload, dict) and isinstance(latest_payload.get("story_ids"), list):
        story_ids = latest_payload.get("story_ids")
        if story_ids:
            if verbose:
                print(f"Loaded story candidates from latest cache meta: {len(story_ids)} ({os.path.basename(latest_file)})")
            return story_ids

    return None


def fetch_item(item_id, timeout, request_delay=0.0, use_cache=False, cache_dir=""):
    cache_path = item_cache_path(cache_dir, item_id) if use_cache and cache_dir else ""
    if cache_path:
        cached = safe_read_json(cache_path)
        if isinstance(cached, dict):
            return cached

    item = fetch_json(f"{HN_API_BASE}/item/{item_id}.json", timeout=timeout)
    if request_delay > 0:
        time.sleep(request_delay)

    if cache_path and isinstance(item, dict):
        safe_write_json(cache_path, item)

    return item


def checkpoint_config(args):
    return {
        "days_back": args.days_back,
        "max_items": args.max_items,
        "batch_size": args.batch_size,
        "max_comments": args.max_comments,
        "min_score": args.min_score,
        "request_delay": args.request_delay,
        "classification_mode": args.classification_mode,
        "llm_provider": args.llm_provider,
        "llm_endpoint": args.llm_endpoint,
        "llm_model": args.llm_model,
        "llm_request_delay": args.llm_request_delay,
        "llm_min_confidence": args.llm_min_confidence,
        "llm_disable_early_reject": args.llm_disable_early_reject,
    }


def checkpoint_matches_core_config(checkpoint_cfg, args):
    if not isinstance(checkpoint_cfg, dict):
        return False
    core_keys = ("days_back", "max_items", "batch_size", "max_comments", "min_score", "request_delay")
    expected = checkpoint_config(args)
    for key in core_keys:
        if checkpoint_cfg.get(key) != expected.get(key):
            return False
    return True


def load_checkpoint(path):
    payload = safe_read_json(path)
    if isinstance(payload, dict):
        return payload
    return None


def save_checkpoint(path, payload):
    safe_write_json(path, payload)


def diagnostics_fields():
    return [
        "story_id", "story_time", "period", "title", "url", "text", "body", "score", "accepted",
        "reasons", "attacks", "countries", "comment_count", "descendants",
        "classifier", "llm_confidence", "llm_rationale", "llm_error"
    ]


def init_diagnostics_file(path, resume):
    if resume and os.path.exists(path):
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=diagnostics_fields())
        writer.writeheader()


def append_diagnostics_rows(path, rows):
    if not rows:
        return
    with open(path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=diagnostics_fields())
        writer.writerows(rows)


def fetch_items_parallel(item_ids, timeout, request_delay, use_cache, cache_dir, max_workers):
    if not item_ids:
        return {}

    workers = max(1, min(max_workers, len(item_ids)))
    if workers == 1:
        return {
            item_id: fetch_item(
                item_id,
                timeout=timeout,
                request_delay=request_delay,
                use_cache=use_cache,
                cache_dir=cache_dir,
            )
            for item_id in item_ids
        }

    fetched = {}
    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_map = {
            executor.submit(
                fetch_item,
                item_id,
                timeout,
                request_delay,
                use_cache,
                cache_dir,
            ): item_id
            for item_id in item_ids
        }
        for future in as_completed(future_map):
            fetched[future_map[future]] = future.result()
    return fetched


def format_duration(seconds):
    total = max(0, int(round(seconds)))
    hours = total // 3600
    minutes = (total % 3600) // 60
    secs = total % 60
    if hours > 0:
        return f"{hours}h {minutes}m {secs}s"
    if minutes > 0:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def prefetch_all_candidates(item_ids, timeout, request_delay, use_cache, cache_dir, verbose, prefetch_workers):
    """Pre-fetch all candidates upfront with high parallelism, cache everything."""
    if not use_cache or not cache_dir or not item_ids:
        return
    if verbose:
        print(f"Pre-fetching {len(item_ids)} items with {prefetch_workers} workers...")
    
    start_time = time.perf_counter()
    workers = max(1, min(prefetch_workers, len(item_ids)))
    
    if workers == 1:
        for item_id in item_ids:
            fetch_item(item_id, timeout, request_delay, use_cache, cache_dir)
    else:
        completed_count = [0]
        last_status_time = [start_time]
        status_interval = 30.0
        next_progress_pct = [10]
        
        with ThreadPoolExecutor(max_workers=workers) as executor:
            future_map = {
                executor.submit(
                    fetch_item,
                    item_id,
                    timeout,
                    request_delay,
                    use_cache,
                    cache_dir,
                ): item_id
                for item_id in item_ids
            }
            
            for future in as_completed(future_map):
                _ = future.result()
                completed_count[0] += 1
                elapsed_total = time.perf_counter() - start_time
                progress_pct = (completed_count[0] / len(item_ids)) * 100
                
                # Print status every 30 seconds OR every 10% progress.
                should_log_time = (elapsed_total - last_status_time[0]) >= status_interval
                should_log_progress = progress_pct >= next_progress_pct[0]
                if verbose and (should_log_time or should_log_progress):
                    rate = completed_count[0] / max(0.01, elapsed_total)
                    remaining = (len(item_ids) - completed_count[0]) / max(0.01, rate)
                    print(f"  Pre-fetch progress: {completed_count[0]}/{len(item_ids)} ({progress_pct:.1f}%) in {format_duration(elapsed_total)} "
                          f"({rate:.1f} items/s, ~{format_duration(remaining)} remaining)")
                    last_status_time[0] = elapsed_total
                    while next_progress_pct[0] <= progress_pct:
                        next_progress_pct[0] += 10
    
    elapsed = time.perf_counter() - start_time
    if verbose:
        rate = len(item_ids) / max(0.01, elapsed)
        print(f"Pre-fetch complete: {len(item_ids)} items in {format_duration(elapsed)} ({rate:.1f} items/s)")


def strip_html(value):
    if not value:
        return ""
    text = html.unescape(value)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def get_default_filename(prefix):
    date_part = datetime.now().strftime("%Y%m%d")
    seq = 1
    while True:
        candidate = f"{prefix}_{date_part}-{seq:02d}.csv"
        if not os.path.exists(candidate):
            return candidate
        seq += 1


def detect_attacks(text_upper):
    detected = set()

    if "DDOS" in text_upper or "DENIAL OF SERVICE" in text_upper:
        detected.add("DDoS")
    if "PHISHING" in text_upper or "SPEAR PHISH" in text_upper:
        detected.add("Phishing")
    if "RANSOMWARE" in text_upper:
        detected.add("Ransomware")
    if "PASSWORD" in text_upper or "PASSWORD SPRAY" in text_upper:
        detected.add("Password Attack")
    if "SQLI" in text_upper or "SQL INJECTION" in text_upper or "SQL I" in text_upper:
        detected.add("SQL Injection")
    if "ACCOUNT HIJACK" in text_upper or "ACCOUNT TAKE" in text_upper or "ACCOUNT TAKEOVER" in text_upper:
        detected.add("Account Hijacking")
    if "DEFACE" in text_upper:
        detected.add("Defacement")
    if "TROJAN" in text_upper or "DROPPER" in text_upper:
        detected.add("Trojan")
    if "VULNERABILITY" in text_upper or "0 DAY" in text_upper or "ZERO DAY" in text_upper or "CVE-" in text_upper:
        detected.add("Vulnerability")
    if "0 DAY" in text_upper or "ZERO DAY" in text_upper:
        detected.add("Zero-day")
    if "APT" in text_upper or "ADVANCED PERSISTENT THREAT" in text_upper or "STATE-SPONSORED" in text_upper:
        detected.add("Advanced persistent threat")
    if "XSS" in text_upper or "CROSS SITE SCRIPT" in text_upper:
        detected.add("XSS")
    if any(keyword in text_upper for keyword in MALWARE_KEYWORDS):
        detected.add("Malware")
    if "BREACH" in text_upper or "LEAK" in text_upper or "EXFILTRAT" in text_upper or "STOLEN DATA" in text_upper:
        detected.add("Data Breach")
    if "DISINFORMATION" in text_upper or "MISINFORMATION" in text_upper or "DEEPFAKE" in text_upper:
        detected.add("Disinformation/Misinformation")
    if "TARGETED ATTACK" in text_upper:
        detected.add("Targeted Attack")
    if "ADWARE" in text_upper:
        detected.add("Adware")
    if "BRUTE FORCE" in text_upper:
        detected.add("Brute Force Attack")
    if "MALVERTIS" in text_upper:
        detected.add("Malvertising")
    if "BACKDOOR" in text_upper or "WEB SHELL" in text_upper:
        detected.add("Backdoor")
    if "BOTNET" in text_upper:
        detected.add("Botnet")
    if "CRYPTOJACK" in text_upper or "CRYPTO JACK" in text_upper or "CRYPTO MINING" in text_upper:
        detected.add("Cryptojacking")
    if "WORM" in text_upper:
        detected.add("Worms")
    if "SPYWARE" in text_upper:
        detected.add("Spyware")
    if "UNKNOWN" in text_upper:
        detected.add("Unknown")

    return detected


def extract_countries(text, url):
    text_norm = f" {text.lower()} "
    victim_found = set()
    fallback_found = set()

    for code, patterns in COUNTRY_PATTERNS.items():
        for pattern in patterns:
            if pattern not in text_norm:
                continue

            if code not in victim_found:
                start = text_norm.find(pattern)
                if start >= 0:
                    window_start = max(0, start - 80)
                    window_end = min(len(text_norm), start + len(pattern) + 80)
                    window = text_norm[window_start:window_end]
                    if any(term in window for term in COUNTRY_CONTEXT_TERMS):
                        victim_found.add(code)
                        break

            fallback_found.add(code)
            break

    if victim_found:
        return sorted(victim_found)

    if not fallback_found:
        return ["?"]

    return sorted(fallback_found)


def contains_cyber_hint(text):
    """Broad prefilter to identify potentially relevant stories."""
    text_lower = text.lower()
    return any(keyword in text_lower for keyword in CYBER_PREFILTER)


def has_real_incident_signal(title, body, url):
    """
    Early rejection filter: check if story contains actual breach/attack language.
    Returns True only if story shows signs of real incident (not just mentioning 'hack').
    Rejects: DIY hacks, project announcements, tutorials, discussions.
    """
    content = f"{title} {body} {url}".lower()
    
    # Must have at least ONE of these real incident markers
    incident_markers = [
        r"\b(compromised|breached|breach|hacked|attackers?|ransomware)\b",
        r"\b(data\s+leak|stolen|exfiltrat|leaked)",
        r"\b(vulnerability|cve-\d+|zero.?day)",
        r"\b(malware|trojan|wiper|backdoor)",
        r"\b(phishing|spear.?phish)",
        r"\b(ddos|denial.?of.?service)",
    ]
    
    has_incident_marker = any(re.search(pattern, content) for pattern in incident_markers)
    
    # Reject obvious non-incidents even if they mention 'hack'
    rejection_patterns = [
        r"\b(show hn|ask hn)\b",  # HN meta
        r"\b(diy|homemade|building|making|tutorial|how-?to)\b",  # DIY projects
        r"(cheap|yellow|display|radio|microwave|console)\s+(hack|hacking)",  # Hardware hacks
        r"\b(library|framework|database|sqlite|sql|parser|pipeline)\b.*\b(implementation|architecture)",  # Code discussions
    ]
    
    is_obvious_nonincident = any(re.search(pattern, content) for pattern in rejection_patterns)
    
    return has_incident_marker and not is_obvious_nonincident


def score_incident(story_text, source_url, title):
    score = 0.0
    reasons = []

    content = f"{title}\n{story_text}"

    for pattern, weight, reason in POSITIVE_PATTERNS:
        if pattern.search(content):
            score += weight
            reasons.append(f"+{reason}")

    for pattern, weight, reason in NEGATIVE_PATTERNS:
        if pattern.search(content):
            score -= weight
            reasons.append(f"-{reason}")

    if source_url:
        host = urlparse(source_url).netloc.lower().replace("www.", "")
        if host in SOURCE_BOOST_DOMAINS:
            score += 0.8
            reasons.append("+source_boost")

    return score, ";".join(reasons)


def fetch_json_post(url, payload, timeout, headers=None, retries=4):
    data = json.dumps(payload).encode("utf-8")
    base_headers = {
        "User-Agent": USER_AGENT,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if headers:
        base_headers.update(headers)

    for attempt in range(retries):
        req = Request(url, data=data, headers=base_headers, method="POST")
        try:
            with urlopen(req, timeout=timeout) as response:
                body = response.read().decode("utf-8")
                return {"ok": True, "status": getattr(response, "status", 200), "body": json.loads(body)}
        except HTTPError as error:
            error_body = ""
            try:
                error_body = error.read().decode("utf-8", errors="ignore")
            except OSError:
                error_body = ""

            if error.code == 429:
                retry_after = 0.0
                try:
                    retry_after = float(error.headers.get("Retry-After", "0") or 0)
                except (TypeError, ValueError):
                    retry_after = 0.0
                if retry_after <= 0:
                    retry_after = min(60.0, 2.0 ** attempt)
                if attempt < retries - 1:
                    print(f"LLM request rate-limited (429); waiting {retry_after:.1f}s before retry {attempt + 2}/{retries}", flush=True)
                    time.sleep(retry_after)
                    continue

            if attempt == retries - 1:
                return {"ok": False, "error": f"http_{error.code}", "detail": error_body[:500]}
            wait_seconds = min(10.0, 0.5 * (attempt + 1))
            print(f"LLM request failed with HTTP {error.code}; waiting {wait_seconds:.1f}s before retry {attempt + 2}/{retries}", flush=True)
            time.sleep(wait_seconds)
        except (URLError, TimeoutError, OSError, json.JSONDecodeError) as error:
            if attempt == retries - 1:
                return {"ok": False, "error": type(error).__name__.lower(), "detail": str(error)[:500]}
            wait_seconds = min(10.0, 0.5 * (attempt + 1))
            print(f"LLM request failed with {type(error).__name__}; waiting {wait_seconds:.1f}s before retry {attempt + 2}/{retries}", flush=True)
            time.sleep(wait_seconds)
    return None


def default_llm_endpoint(provider):
    if provider == "ollama":
        return DEFAULT_OLLAMA_ENDPOINT
    if provider == "openrouter":
        return DEFAULT_OPENROUTER_ENDPOINT
    return ""


def normalize_attack_list(values):
    if not isinstance(values, list):
        return []
    allowed = set(ATTACKS)
    normalized = []
    seen = set()
    for value in values:
        if not isinstance(value, str):
            continue
        candidate = value.strip()
        if candidate in allowed and candidate not in seen:
            normalized.append(candidate)
            seen.add(candidate)
    return normalized


def normalize_country_list(values):
    if not isinstance(values, list):
        return []
    allowed = {country for country in COUNTRIES if country != "ALL"}
    normalized = []
    seen = set()
    for value in values:
        if not isinstance(value, str):
            continue
        candidate = value.strip().upper()
        if candidate in allowed and candidate not in seen:
            normalized.append(candidate)
            seen.add(candidate)
    return normalized


def normalize_country_codes(value):
    allowed = {country for country in COUNTRIES if country != "ALL"}
    normalized = []
    seen = set()

    if isinstance(value, str):
        raw = value.strip().upper()
        if not raw:
            return []
        if raw == "?":
            return ["?"]
        tokens = [token for token in re.split(r"[^A-Z?]+", raw) if token]
    elif isinstance(value, list):
        tokens = []
        for item in value:
            if isinstance(item, str):
                tokens.extend([token for token in re.split(r"[^A-Z?]+", item.strip().upper()) if token])
    else:
        return []

    for token in tokens:
        if token == "?":
            continue
        if token in allowed and token not in seen:
            normalized.append(token)
            seen.add(token)
    return normalized


def truncate_text(text, max_chars):
    if max_chars <= 0 or len(text) <= max_chars:
        return text
    head = text[:max_chars]
    return f"{head}\n\n[TRUNCATED]"


def parse_json_from_text(raw_text):
    if not raw_text or not isinstance(raw_text, str):
        return None
    text = raw_text.strip()
    if not text:
        return None

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return None

    snippet = text[start:end + 1]
    try:
        return json.loads(snippet)
    except json.JSONDecodeError:
        return None


def load_llm_api_key(api_key_file, api_key_env):
    if api_key_file:
        try:
            with open(api_key_file, "r", encoding="utf-8") as f:
                key = f.read().strip()
                if key:
                    return key
        except OSError:
            pass
    return os.getenv(api_key_env, "").strip()


def build_llm_classification_prompt(title, body, url, combined_text, max_chars):
    # allowed_attacks = ", ".join(ATTACKS)
    allowed_countries = ", ".join([country for country in COUNTRIES if country != "ALL"])
    clipped = truncate_text(combined_text, max_chars)

    return (
"Classify this Hacker News story for cyber-incident extraction. "
"Return ONLY valid JSON matching this schema exactly: "
"{\"rationale\": string, \"is_real_incident\": bool, \"attacks\": [string], "
"\"victim_country_codes\": string, \"confidence\": number}.\n\n"

"## Instructions\n"
"Write rationale FIRST, then let it determine your other fields.\n\n"

"### is_real_incident\n"
"true ONLY for a single, specific, named, real-world incident with an identifiable victim — "
"not for articles that discuss cyber incidents in general, report on trends, or describe "
"multiple historical incidents. "
"Exclude tutorials, opinions, prevention advice, tool releases, and research without a concrete victim.\n\n"

"### attacks\n"
"Match the described behaviour to ONLY one of these definitions. "
"The attack method must be explicitly described in the text — do not infer from outcomes. "
"Verbs like 'hacked', 'stole', 'leaked', 'compromised' describe outcomes, not methods. "
"When in doubt, use ['Unknown'] — it is always better to use ['Unknown'] than to guess. "
"If no definition fits or the method is not described, use ['Unknown'].\n"
f"{chr(10).join(f'  - {k}: {v}' for k, v in ATTACKS_ANNOTATED.items())}\n\n"

"### victim_country_codes\n"
f"Use only these codes: {allowed_countries}.\n"
"Record where the VICTIM is located only — the attacker's country is irrelevant. "
"In '[Subject] hacked/attacked/breached [object]', subject is the attacker, object is the victim. "
"Only assign a code if the victim's country is explicitly named in the text "
"(e.g. 'Australian hospital', 'UK government'). "
"Do not infer from company names, domains, or world knowledge. "
"'International' or 'global' describes operation scope, not victim location. "
"Use '-' as the only separator (e.g. 'AU-SE'). Prefer '?' over guessing.\n\n"

"### confidence\n"
"Float 0-1 based only on evidence present in the text.\n\n"

"### rationale\n"
"One sentence citing specific evidence from THIS story for your attack and country choices. "
"If no attack method is named, state that — then attacks must be ['Unknown']. "
"If no victim country is named, state that — then victim_country_codes must be '?'. "
"If is_real_incident=false, attacks must be ['Unknown'] and victim_country_codes must be '?'.\n\n"

"## Story to classify\n"
f"TITLE: {title}\n"
f"URL: {url}\n"
f"BODY: {body}\n"
f"TEXT: {clipped}\n"
    )


def llm_classify_story(args, title, body, url, combined_text):
    endpoint = args.llm_endpoint.strip() or default_llm_endpoint(args.llm_provider)
    if not endpoint:
        return None

    prompt = build_llm_classification_prompt(title, body, url, combined_text, args.llm_max_chars)
    parsed = None

    if args.llm_provider == "ollama":
        payload = {
            "model": args.llm_model,
            "prompt": prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0},
        }
        response = fetch_json_post(endpoint, payload, timeout=args.llm_timeout)
        if isinstance(response, dict) and response.get("ok"):
            parsed = parse_json_from_text(response.get("body", {}).get("response", ""))
        elif isinstance(response, dict):
            return {"error": response.get("error", "unknown"), "detail": response.get("detail", "")}
    else:
        api_key = load_llm_api_key(args.llm_api_key_file, args.llm_api_key_env)
        if not api_key:
            return {"error": "missing_api_key", "detail": args.llm_api_key_file or args.llm_api_key_env}

        payload = {
            "model": args.llm_model,
            "temperature": 0,
            "messages": [
                {
                    "role": "system",
                    "content": "You are a strict JSON classifier. Return only JSON.",
                },
                {
                    "role": "user",
                    "content": prompt,
                },
            ],
        }
        headers = {"Authorization": f"Bearer {api_key}"}
        response = fetch_json_post(endpoint, payload, timeout=args.llm_timeout, headers=headers)
        if isinstance(response, dict) and response.get("ok"):
            choices = response.get("body", {}).get("choices")
            if isinstance(choices, list) and choices:
                content = choices[0].get("message", {}).get("content", "")
                parsed = parse_json_from_text(content)
        elif isinstance(response, dict):
            return {"error": response.get("error", "unknown"), "detail": response.get("detail", "")}

    if args.llm_request_delay > 0:
        time.sleep(args.llm_request_delay)

    if not isinstance(parsed, dict):
        return {"error": "parse_failure", "detail": "LLM response could not be parsed as JSON"}


    # New schema: rationale first, then is_real_incident, attacks, victim_country_codes, confidence
    rationale = parsed.get("rationale", "")
    if not isinstance(rationale, str):
        rationale = ""
    rationale = rationale.strip()

    is_real_incident = bool(parsed.get("is_real_incident", False))
    attacks = normalize_attack_list(parsed.get("attacks", []))
    country_value = parsed.get("victim_country_codes")
    if country_value is None:
        country_value = parsed.get("countries", [])
    countries = normalize_country_codes(country_value)
    confidence = parsed.get("confidence", 0.0)
    try:
        confidence = float(confidence)
    except (TypeError, ValueError):
        confidence = 0.0
    confidence = max(0.0, min(1.0, confidence))

    evidence_countries = [c for c in extract_countries(combined_text, url) if c != "?"]
    if evidence_countries:
        countries = [c for c in countries if c in evidence_countries]

    if len(countries) > 3:
        countries = []

    if not countries:
        countries = ["?"]

    if not is_real_incident:
        attacks = ["Unknown"]
        countries = ["?"]
    elif not attacks:
        attacks = ["Others"]

    return {
        "is_real_incident": is_real_incident,
        "attacks": attacks,
        "countries": countries,
        "confidence": confidence,
        "rationale": rationale,
        "error": "",
        "detail": "",
    }


def combine_classifications(args, rule_score, rule_reasons, rule_attacks, rule_countries, llm_result):
    rule_accepted = rule_score >= args.min_score

    if args.classification_mode == "rules":
        return {
            "accepted": rule_accepted,
            "attacks": rule_attacks,
            "countries": rule_countries,
            "reasons": rule_reasons,
            "classifier": "rules",
            "llm_confidence": "",
            "llm_rationale": "",
            "llm_error": "",
        }

    if not llm_result or llm_result.get("error"):
        llm_error = llm_result.get("error", "unavailable") if isinstance(llm_result, dict) else "unavailable"
        if args.classification_mode == "llm":
            merged_reasons = rule_reasons
            error_reason = f"llm_error:{llm_error}"
            if merged_reasons:
                merged_reasons = f"{merged_reasons};{error_reason}"
            else:
                merged_reasons = error_reason
            return {
                "accepted": False,
                "attacks": ["Others"],
                "countries": ["?"],
                "reasons": merged_reasons,
                "classifier": "llm_error",
                "llm_confidence": "",
                "llm_rationale": "",
                "llm_error": llm_error,
            }

        merged_reasons = rule_reasons
        fallback_reason = f"llm_{llm_error}"
        if merged_reasons:
            merged_reasons = f"{merged_reasons};{fallback_reason}"
        else:
            merged_reasons = fallback_reason
        return {
            "accepted": rule_accepted,
            "attacks": rule_attacks,
            "countries": rule_countries,
            "reasons": merged_reasons,
            "classifier": f"{args.classification_mode}:rules_fallback",
            "llm_confidence": "",
            "llm_rationale": "",
            "llm_error": llm_error,
        }


    llm_accepted = llm_result["is_real_incident"]
    if args.classification_mode == "llm":
        llm_attacks = llm_result["attacks"] if llm_result["attacks"] else ["Unknown"]
        llm_countries = llm_result["countries"] if llm_result.get("countries") else ["?"]
    else:
        llm_attacks = llm_result["attacks"] if llm_result["attacks"] else rule_attacks
        llm_countries = llm_result["countries"] if llm_result.get("countries") else rule_countries

    if not llm_accepted:
        llm_attacks = ["Unknown"]
        llm_countries = ["?"]

    # Always use rationale and confidence from new schema
    llm_confidence = llm_result.get("confidence", "")
    llm_rationale = llm_result.get("rationale", "")

    if args.classification_mode == "llm":
        # Only include rule-based reasons, do not append rationale to avoid duplication
        merged_reasons = rule_reasons
        return {
            "accepted": llm_accepted,
            "attacks": llm_attacks,
            "countries": llm_countries,
            "reasons": merged_reasons,
            "classifier": "llm",
            "llm_confidence": f"{llm_confidence:.3f}",
            "llm_rationale": llm_rationale,
            "llm_error": "",
        }

    use_llm = llm_confidence >= args.llm_min_confidence
    if use_llm:
        merged_reasons = rule_reasons
        llm_reason = f"llm_override:{llm_rationale}" if llm_rationale else "llm_override"
        if merged_reasons:
            merged_reasons = f"{merged_reasons};{llm_reason}"
        else:
            merged_reasons = llm_reason
        return {
            "accepted": llm_accepted,
            "attacks": llm_attacks,
            "countries": llm_countries,
            "reasons": merged_reasons,
            "classifier": "hybrid:llm_override",
            "llm_confidence": f"{llm_confidence:.3f}",
            "llm_rationale": llm_rationale,
            "llm_error": "",
        }

    merged_reasons = rule_reasons
    low_conf_reason = f"llm_low_conf:{llm_confidence:.2f}"
    if merged_reasons:
        merged_reasons = f"{merged_reasons};{low_conf_reason}"
    else:
        merged_reasons = low_conf_reason
    return {
        "accepted": rule_accepted,
        "attacks": rule_attacks,
        "countries": rule_countries,
        "reasons": merged_reasons,
        "classifier": "hybrid:rules",
        "llm_confidence": f"{llm_confidence:.3f}",
        "llm_rationale": llm_rationale,
        "llm_error": "",
    }


def build_periods(start_dt, end_dt):
    periods = []
    current = datetime(start_dt.year, start_dt.month, 1)
    end_marker = datetime(end_dt.year, end_dt.month, 1)
    while current <= end_marker:
        periods.append(current.strftime("%m/%Y"))
        if current.month == 12:
            current = datetime(current.year + 1, 1, 1)
        else:
            current = datetime(current.year, current.month + 1, 1)
    return periods


def initialize_counter(periods):
    counter = {}
    for attack in ATTACKS:
        for country in COUNTRIES:
            counter[f"{attack}-{country}"] = {period: 0 for period in periods}
    return counter


def increment(counter, attack, country, period):
    counter[f"{attack}-{country}"][period] += 1
    counter[f"{attack}-ALL"][period] += 1


def collect_story_text(item, max_comments, timeout, request_delay, use_cache, cache_dir, comment_workers):
    title = strip_html(item.get("title", ""))
    body = strip_html(item.get("text", ""))
    url = item.get("url", "") or ""

    comment_texts = []
    # Only fetch comments if max_comments > 0
    if max_comments > 0:
        kids = item.get("kids", [])[:max_comments]
        if kids:
            fetched_comments = fetch_items_parallel(
                kids,
                timeout=timeout,
                request_delay=request_delay,
                use_cache=use_cache,
                cache_dir=cache_dir,
                max_workers=max(1, comment_workers),
            )
            for kid in kids:
                comment = fetched_comments.get(kid)
                if not comment or comment.get("deleted") or comment.get("dead"):
                    continue
                if comment.get("type") != "comment":
                    continue
                comment_text = strip_html(comment.get("text", ""))
                if comment_text:
                    comment_texts.append(comment_text)

    joined_comments = "\n".join(comment_texts)
    combined = "\n".join(part for part in [title, body, joined_comments, url] if part)
    return title, body, url, combined, len(comment_texts)


def write_monthly_output(path, counter, periods):
    ordered_keys = [f"{attack}-{country}" for attack in ATTACKS for country in COUNTRIES]
    fields = ["Period"] + ordered_keys

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for period in periods:
            row = {"Period": period}
            for key in ordered_keys:
                row[key] = counter[key][period]
            writer.writerow(row)


def write_diagnostics(path, rows):
    fields = [
        "story_id", "story_time", "period", "title", "url", "score", "accepted",
        "reasons", "attacks", "countries", "comment_count", "descendants",
        "classifier", "llm_confidence", "llm_rationale", "llm_error"
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def write_summary(path, row):
    fields = [
        "run_timestamp_utc",
        "days_back",
        "max_items",
        "max_comments",
        "min_score",
        "scanned_raw_items",
        "scanned_stories",
        "cyber_candidates_scored",
        "accepted_incidents",
        "rejected_candidates",
        "reject_rate",
        "us_share_accepted",
        "non_us_share_accepted",
        "unknown_share_accepted",
        "others_share_accepted",
        "monthly_output_file",
        "diagnostics_output_file",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerow(row)


def find_id_boundary_batch_search(max_item, start_dt, timeout, use_cache, cache_dir, request_delay, verbose):
    """
    Find the earliest ID whose timestamp is inside the requested window.
    Uses binary search over item IDs and reads item timestamps (any type) for monotonicity.
    """
    if start_dt is None or max_item is None:
        return max_item

    lo = 1
    hi = max_item
    boundary = max_item

    while lo <= hi:
        mid = (lo + hi) // 2
        item = fetch_item(
            mid,
            timeout=timeout,
            request_delay=0,
            use_cache=use_cache,
            cache_dir=cache_dir,
        )

        if not item or not isinstance(item, dict) or not item.get("time"):
            # Deleted/missing items are rare; move right so search still converges.
            lo = mid + 1
            continue

        item_dt = datetime.fromtimestamp(item.get("time"), timezone.utc)
        if item_dt >= start_dt:
            boundary = mid
            hi = mid - 1
        else:
            lo = mid + 1

    if verbose:
        print(f"Boundary search complete: estimated cutoff ID around {boundary}")
    return boundary


def gather_story_id_candidates(
    max_items,
    timeout,
    start_dt=None,
    stale_streak=100,
    verbose=False,
    report_every=100,
    use_cache=False,
    cache_dir="",
    refresh_candidates=False,
    request_delay=0.0,
    gather_workers=80,
):
    candidate_cache = candidate_cache_path(cache_dir, start_dt, max_items) if use_cache and cache_dir else ""
    if candidate_cache and not refresh_candidates:
        cached = safe_read_json(candidate_cache)
        if isinstance(cached, dict) and isinstance(cached.get("story_ids"), list):
            if verbose:
                print(f"Loaded cached candidates: {len(cached['story_ids'])}")
            return cached["story_ids"]

    story_ids = []
    seen = set()
    checked_ids = 0

    for endpoint in ("newstories", "topstories"):
        ids = fetch_json(f"{HN_API_BASE}/{endpoint}.json", timeout=timeout)
        if not isinstance(ids, list):
            continue
        for item_id in ids:
            if item_id in seen:
                continue
            seen.add(item_id)
            story_ids.append(item_id)
            if max_items > 0 and len(story_ids) >= max_items:
                return story_ids

    max_item = fetch_json(f"{HN_API_BASE}/maxitem.json", timeout=timeout)
    if not isinstance(max_item, int):
        return story_ids

    unlimited = max_items <= 0
    stale_count = 0
    lower_bound = 0 if unlimited else max(max_item - max_items * 4, 0)
    chunk_size = 500

    if unlimited and start_dt is not None:
        if verbose:
            print("Searching for time-boundary...")
        boundary_id = find_id_boundary_batch_search(
            max_item,
            start_dt,
            timeout,
            use_cache,
            cache_dir,
            request_delay,
            verbose,
        )
        # Small buffer below estimated boundary to avoid missing edge cases.
        lower_bound = max(0, boundary_id - 500)

    total_ids_to_check = max(1, max_item - lower_bound + 1)

    current_id = max_item
    while current_id >= lower_bound:
        if not unlimited and len(story_ids) >= max_items:
            break

        block_start = max(lower_bound, current_id - chunk_size + 1)
        block_ids = [item_id for item_id in range(current_id, block_start - 1, -1) if item_id not in seen]
        current_id = block_start - 1

        if not block_ids:
            continue

        checked_ids += len(block_ids)
        if verbose:
            progress_pct = min(100.0, (checked_ids / total_ids_to_check) * 100.0)
            print(
                f"Gathering chunk: ids {block_ids[-1]}-{block_ids[0]} "
                f"({progress_pct:.1f}% complete, checked {checked_ids}, collected {len(story_ids)} so far)"
            )
        fetched = fetch_items_parallel(
            block_ids,
            timeout=timeout,
            request_delay=request_delay,
            use_cache=use_cache,
            cache_dir=cache_dir,
            max_workers=max(1, gather_workers),
        )

        for item_id in block_ids:
            if item_id in seen:
                continue
            seen.add(item_id)

            item = fetched.get(item_id)
            if not item or item.get("deleted") or item.get("dead") or item.get("type") != "story":
                continue

            story_time = item.get("time")
            if not story_time:
                continue

            if start_dt is not None:
                story_dt = datetime.fromtimestamp(story_time, timezone.utc)
                if story_dt < start_dt:
                    stale_count += 1
                    if unlimited and stale_count >= stale_streak:
                        current_id = -1
                        break
                    continue
                stale_count = 0

            story_ids.append(item_id)
            if not unlimited and len(story_ids) >= max_items:
                break

        if verbose and checked_ids % report_every == 0:
            print(
                f"Gathering candidates: checked {checked_ids} ids, collected {len(story_ids)} stories"
            )

    if candidate_cache:
        safe_write_json(candidate_cache, {"story_ids": story_ids, "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")})

    return story_ids


def main():
    args = parse_args()
    batch_size = max(1, args.batch_size)
    args.max_workers = max(1, args.max_workers)
    args.comment_workers = max(1, args.comment_workers)
    args.gather_workers = max(1, args.gather_workers)
    args.prefetch_workers = max(1, args.prefetch_workers)
    args.status_every = max(1, args.status_every)
    args.llm_min_confidence = max(0.0, min(1.0, args.llm_min_confidence))
    args.llm_max_chars = max(500, args.llm_max_chars)

    if args.reprocess_cached and args.resume:
        print("Warning: --reprocess-cached overrides --resume; starting from batch 1 with cached data")

    end_dt = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(days=args.days_back)
    periods = build_periods(start_dt, end_dt)
    if args.clear_cache:
        clear_directory(args.cache_dir)

    if args.use_cache:
        ensure_dir(os.path.join(args.cache_dir, "items"))
        ensure_dir(os.path.join(args.cache_dir, "meta"))

    checkpoint = None
    if args.resume and not args.reprocess_cached:
        checkpoint = load_checkpoint(args.checkpoint_file)
        if checkpoint and checkpoint.get("config") != checkpoint_config(args):
            print("Warning: checkpoint config differs from current args; ignoring checkpoint")
            checkpoint = None

    reprocess_seed_checkpoint = None
    reprocess_seed_story_ids = None
    if args.reprocess_cached:
        # Fast path: read candidate list from cache meta file instead of parsing a large checkpoint.
        if args.use_cache and args.cache_dir:
            reprocess_seed_story_ids = load_cached_story_candidates(
                args.cache_dir,
                start_dt,
                args.max_items,
                verbose=args.verbose,
            )

        if not reprocess_seed_story_ids:
            if args.verbose:
                print("Loading story candidates from checkpoint...")
            candidate_seed = load_checkpoint(args.checkpoint_file)
            if candidate_seed and checkpoint_matches_core_config(candidate_seed.get("config"), args):
                if isinstance(candidate_seed.get("story_id_candidates"), list) and candidate_seed.get("story_id_candidates"):
                    reprocess_seed_checkpoint = candidate_seed
                else:
                    print("Warning: reprocess checkpoint has no story_id_candidates; falling back to candidate gather")
            elif candidate_seed:
                print("Warning: reprocess checkpoint core config differs; falling back to candidate gather")

    if checkpoint:
        output_file = checkpoint.get("output_file", "")
        diag_file = checkpoint.get("diag_file", "")
        summary_file = checkpoint.get("summary_file", "")
        story_id_candidates = checkpoint.get("story_id_candidates", [])
        accepted = checkpoint.get("accepted", 0)
        rejected = checkpoint.get("rejected", 0)
        scanned_items = checkpoint.get("scanned_items", 0)
        scanned_stories = checkpoint.get("scanned_stories", 0)
        counter = checkpoint.get("counter", initialize_counter(periods))
        accepted_country_hits = checkpoint.get("accepted_country_hits", {country: 0 for country in COUNTRIES if country != "ALL"})
        accepted_attack_hits = checkpoint.get("accepted_attack_hits", {attack: 0 for attack in ATTACKS})
        resume_batch_index = checkpoint.get("last_completed_batch_index", -1) + 1
    else:
        output_file = args.output_file.strip() or get_default_filename("hn_pilot_output")
        diag_file = args.diagnostics_file.strip() or get_default_filename("hn_pilot_diagnostics")
        summary_file = args.summary_file.strip() or get_default_filename("hn_pilot_summary")
        if reprocess_seed_story_ids:
            story_id_candidates = reprocess_seed_story_ids
        elif reprocess_seed_checkpoint:
            story_id_candidates = reprocess_seed_checkpoint.get("story_id_candidates", [])
            if args.verbose:
                print(f"Loaded story candidates from checkpoint: {len(story_id_candidates)}")
        else:
            story_id_candidates = gather_story_id_candidates(
                args.max_items,
                args.timeout,
                start_dt=start_dt,
                verbose=args.verbose,
                use_cache=args.use_cache,
                cache_dir=args.cache_dir,
                refresh_candidates=args.refresh_candidates,
                request_delay=args.request_delay,
                gather_workers=args.gather_workers,
            )
        if not story_id_candidates:
            print("Error: could not gather HN story candidates", file=sys.stderr)
            return 1

        accepted = 0
        rejected = 0
        scanned_items = 0
        scanned_stories = 0
        counter = initialize_counter(periods)
        accepted_country_hits = {country: 0 for country in COUNTRIES if country != "ALL"}
        accepted_attack_hits = {attack: 0 for attack in ATTACKS}
        resume_batch_index = 0

    init_diagnostics_file(diag_file, resume=bool(checkpoint))

    if args.use_cache and not checkpoint and not args.reprocess_cached:
        prefetch_all_candidates(
            story_id_candidates,
            timeout=args.timeout,
            request_delay=args.request_delay,
            use_cache=args.use_cache,
            cache_dir=args.cache_dir,
            verbose=args.verbose,
            prefetch_workers=args.prefetch_workers,
        )

    if args.verbose:
        print(f"Story candidates: {len(story_id_candidates)}")
        print(f"Window: {start_dt.date()} to {end_dt.date()}")
        print(f"Batch size: {batch_size}")
        print(f"Parallel workers: items={args.max_workers}, comments={args.comment_workers}")
        print(f"Classification mode: {args.classification_mode}")
        if args.classification_mode in ("llm", "hybrid"):
            endpoint = args.llm_endpoint.strip() or default_llm_endpoint(args.llm_provider)
            print(f"LLM provider: {args.llm_provider}")
            print(f"LLM endpoint: {endpoint or 'n/a'}")
            print(f"LLM model: {args.llm_model}")
            if args.classification_mode == "hybrid":
                print(f"LLM min confidence: {args.llm_min_confidence:.2f}")
        if checkpoint:
            print(f"Resuming from batch {resume_batch_index + 1}")

    if args.classification_mode in ("llm", "hybrid"):
        endpoint = args.llm_endpoint.strip() or default_llm_endpoint(args.llm_provider)
        if not endpoint:
            print(
                "Warning: no LLM endpoint resolved; falling back to rules unless endpoint is provided",
                file=sys.stderr,
            )
        if args.llm_provider in ("openrouter", "custom"):
            api_key = load_llm_api_key(args.llm_api_key_file, args.llm_api_key_env)
            if not api_key:
                print(
                    f"Warning: API key missing ({args.llm_api_key_env} env or --llm-api-key-file); LLM calls will be skipped and rules fallback will be used",
                    file=sys.stderr,
                )

    total_story_ids = len(story_id_candidates)
    total_batches = (total_story_ids + batch_size - 1) // batch_size if total_story_ids > 0 else 0
    batch_durations = deque(maxlen=6)

    for batch_start in range(resume_batch_index * batch_size, total_story_ids, batch_size):
        batch_wall_start = time.perf_counter()
        batch_end = min(batch_start + batch_size, total_story_ids)
        batch_story_ids = story_id_candidates[batch_start:batch_end]
        batch_number = batch_start // batch_size + 1

        fetched_items = fetch_items_parallel(
            batch_story_ids,
            timeout=args.timeout,
            request_delay=args.request_delay,
            use_cache=args.use_cache,
            cache_dir=args.cache_dir,
            max_workers=min(6, args.max_workers),
        )

        batch_story_dates = []
        for item_id in batch_story_ids:
            item = fetched_items.get(item_id)
            if not item or item.get("deleted") or item.get("dead") or item.get("type") != "story":
                continue
            story_time = item.get("time")
            if not story_time:
                continue
            batch_story_dates.append(datetime.fromtimestamp(story_time, timezone.utc))

        if batch_story_dates:
            batch_min_dt = min(batch_story_dates).strftime("%Y-%m-%d")
            batch_max_dt = max(batch_story_dates).strftime("%Y-%m-%d")
        else:
            batch_min_dt = "n/a"
            batch_max_dt = "n/a"

        if args.verbose:
            print(
                f"Processing batch {batch_number}: items {batch_start + 1}-{batch_end} of {total_story_ids} "
                f"(date range: {batch_min_dt} to {batch_max_dt})",
                flush=True,
            )

        batch_accepted = 0
        batch_rejected = 0
        batch_diag_rows = []

        for batch_idx, item_id in enumerate(batch_story_ids, start=1):
            scanned_items += 1
            if args.verbose and (batch_idx % args.status_every == 0):
                print(
                    f"  Batch {batch_number} progress: {batch_idx}/{len(batch_story_ids)} ids "
                    f"(scanned stories={scanned_stories}, scored candidates={accepted + rejected})",
                    flush=True,
                )
            item = fetched_items.get(item_id)
            if not item or item.get("deleted") or item.get("dead"):
                continue
            if item.get("type") != "story":
                continue

            story_time = item.get("time")
            if not story_time:
                continue

            story_dt = datetime.fromtimestamp(story_time, timezone.utc)
            if story_dt < start_dt:
                # Continue walking: item IDs and times are mostly monotonic, but not strict.
                continue

            scanned_stories += 1

            title = strip_html(item.get("title", ""))
            body = strip_html(item.get("text", ""))
            url = item.get("url", "") or ""
            base_text = "\n".join(part for part in [title, body, url] if part)

            if not contains_cyber_hint(base_text):
                continue

            use_early_reject = (
                args.classification_mode == "rules"
                or (args.classification_mode in ("llm", "hybrid") and not args.llm_disable_early_reject)
            )
            if use_early_reject and not has_real_incident_signal(title, body, url):
                continue

            title, body, url, combined_text, comment_count = collect_story_text(
                item,
                max_comments=args.max_comments,
                timeout=args.timeout,
                request_delay=args.request_delay,
                use_cache=args.use_cache,
                cache_dir=args.cache_dir,
                comment_workers=args.comment_workers,
            )

            score, reasons = score_incident(combined_text, url, title)
            rule_attacks = sorted(detect_attacks(combined_text.upper()))
            if not rule_attacks:
                rule_attacks = ["Others"]

            rule_countries = extract_countries(combined_text, url)

            llm_result = None
            if args.classification_mode in ("llm", "hybrid"):
                llm_result = llm_classify_story(args, title, body, url, combined_text)

            classification = combine_classifications(
                args,
                rule_score=score,
                rule_reasons=reasons,
                rule_attacks=rule_attacks,
                rule_countries=rule_countries,
                llm_result=llm_result,
            )

            accepted_flag = classification["accepted"]
            attacks = classification["attacks"]
            countries = classification["countries"]
            reasons = classification["reasons"]
            period = story_dt.strftime("%m/%Y")
            if period not in counter["DDoS-US"]:
                continue

            if accepted_flag:
                accepted += 1
                batch_accepted += 1
                for attack in attacks:
                    for country in countries:
                        increment(counter, attack, country, period)
                        accepted_country_hits[country] = accepted_country_hits.get(country, 0) + 1
                    accepted_attack_hits[attack] = accepted_attack_hits.get(attack, 0) + 1
            else:
                rejected += 1
                batch_rejected += 1

            batch_diag_rows.append({
                "story_id": item.get("id", ""),
                "story_time": story_dt.strftime("%Y-%m-%d"),
                "period": period,
                "title": title,
                "url": url,
                "text": item.get("text", ""),
                "body": body,
                "score": round(score, 2),
                "accepted": int(accepted_flag),
                "reasons": reasons,
                "attacks": "|".join(attacks),
                "countries": "|".join(countries),
                "comment_count": comment_count,
                "descendants": item.get("descendants", 0),
                "classifier": classification["classifier"],
                "llm_confidence": classification["llm_confidence"],
                "llm_rationale": classification["llm_rationale"],
                "llm_error": classification["llm_error"],
            })

        append_diagnostics_rows(diag_file, batch_diag_rows)

        checkpoint_payload = {
            "run_timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "config": checkpoint_config(args),
            "output_file": output_file,
            "diag_file": diag_file,
            "summary_file": summary_file,
            "story_id_candidates": story_id_candidates,
            "last_completed_batch_index": (batch_start // batch_size),
            "last_batch_date_range": {"min": batch_min_dt, "max": batch_max_dt},
            "accepted": accepted,
            "rejected": rejected,
            "scanned_items": scanned_items,
            "scanned_stories": scanned_stories,
            "counter": counter,
            "accepted_country_hits": accepted_country_hits,
            "accepted_attack_hits": accepted_attack_hits,
        }
        save_checkpoint(args.checkpoint_file, checkpoint_payload)

        batch_elapsed = time.perf_counter() - batch_wall_start
        batch_durations.append(batch_elapsed)
        avg_batch_seconds = sum(batch_durations) / len(batch_durations)
        remaining_batches = max(0, total_batches - batch_number)
        eta_seconds = remaining_batches * avg_batch_seconds

        if args.verbose:
            print(
                f"Batch {batch_number} done: accepted={batch_accepted}, rejected={batch_rejected}, "
                f"cumulative accepted={accepted}, cumulative rejected={rejected}, "
                f"batch_time={format_duration(batch_elapsed)}, ETA={format_duration(eta_seconds)}",
                flush=True,
            )

    write_monthly_output(output_file, counter, periods)

    total_candidates = accepted + rejected
    reject_rate = (rejected / total_candidates) if total_candidates > 0 else None

    total_country_hits = sum(accepted_country_hits.values())
    if total_country_hits > 0:
        us_hits = accepted_country_hits.get("US", 0)
        unknown_hits = accepted_country_hits.get("?", 0)
        non_us_hits = total_country_hits - us_hits - unknown_hits
        us_share = us_hits / total_country_hits
        non_us_share = non_us_hits / total_country_hits
        unknown_share = unknown_hits / total_country_hits
    else:
        us_share = None
        non_us_share = None
        unknown_share = None

    total_attack_hits = sum(accepted_attack_hits.values())
    others_share = (accepted_attack_hits.get("Others", 0) / total_attack_hits) if total_attack_hits > 0 else None

    write_summary(summary_file, {
        "run_timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "days_back": args.days_back,
        "max_items": args.max_items,
        "max_comments": args.max_comments,
        "min_score": args.min_score,
        "scanned_raw_items": scanned_items,
        "scanned_stories": scanned_stories,
        "cyber_candidates_scored": total_candidates,
        "accepted_incidents": accepted,
        "rejected_candidates": rejected,
        "reject_rate": "" if reject_rate is None else f"{reject_rate:.6f}",
        "us_share_accepted": "" if us_share is None else f"{us_share:.6f}",
        "non_us_share_accepted": "" if non_us_share is None else f"{non_us_share:.6f}",
        "unknown_share_accepted": "" if unknown_share is None else f"{unknown_share:.6f}",
        "others_share_accepted": "" if others_share is None else f"{others_share:.6f}",
        "monthly_output_file": output_file,
        "diagnostics_output_file": diag_file,
    })

    print("\nHN pilot completed")
    print(f"Scanned raw items: {scanned_items}")
    print(f"Scanned stories: {scanned_stories}")
    print(f"Cyber candidates scored: {total_candidates}")
    print(f"Accepted incidents: {accepted}")
    print(f"Rejected candidates: {rejected}")
    print(f"Monthly output: {output_file}")
    print(f"Diagnostics output: {diag_file}")
    print(f"Summary output: {summary_file}")

    if reject_rate is not None:
        print(f"Reject rate: {reject_rate:.1%}")

    if total_country_hits > 0:
        print(f"Country mix (accepted): US={us_share:.1%}, non-US={non_us_share:.1%}, unknown={unknown_share:.1%}")
    else:
        print("Country mix (accepted): n/a (no accepted incidents)")

    if total_attack_hits > 0:
        print(f"Others share (accepted): {others_share:.1%}")
    else:
        print("Others share (accepted): n/a (no accepted incidents)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
