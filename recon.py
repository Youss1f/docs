#!/usr/bin/env python3
import argparse
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen


LOG_FILE = Path("logs/recon.log")
OUTPUT_ROOT = Path("output")
DB_PATH = Path("recon.db")
DEFAULT_FFUF_WORDLIST = Path("wordlists/common.txt")
DEFAULT_STATIC_EXTENSIONS = {
    ".7z",
    ".avi",
    ".css",
    ".eot",
    ".gif",
    ".ico",
    ".jpeg",
    ".jpg",
    ".js.map",
    ".map",
    ".mp3",
    ".mp4",
    ".otf",
    ".png",
    ".svg",
    ".ttf",
    ".wav",
    ".webm",
    ".webp",
    ".woff",
    ".woff2",
}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Config:
    target_domain: str
    ffuf_wordlist: Path
    ffuf_extensions: str
    ffuf_rate: int
    ffuf_threads: int
    httpx_rate: int
    dnsx_rate: int
    katana_rate: int
    nuclei_rate: int
    webhook_url: str
    nuclei_severity: str
    ffuf_targets_limit: int
    retries: int
    retry_delay: int
    command_timeout: int
    webhook_retries: int
    output_root: Path
    db_path: Path
    env_file: Path


@dataclass
class ReconResults:
    subdomains: Set[str]
    live_hosts: Set[str]
    endpoints: Set[str]
    vulnerabilities: List[Dict[str, str]]


@dataclass
class CommandResult:
    stdout: str
    stderr: str
    returncode: int
    timed_out: bool = False


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Authorized-scope daily recon runner with diffing and alerts.",
    )
    parser.add_argument(
        "--target-domain",
        default="",
        help="Primary authorized root domain, for example example.com.",
    )
    parser.add_argument(
        "--env-file",
        default=".env",
        help="Optional dotenv-style file. Defaults to .env if present.",
    )
    parser.add_argument(
        "--output-dir",
        default="",
        help="Override artifact output directory. Defaults to output/.",
    )
    parser.add_argument(
        "--db-path",
        default="",
        help="Override SQLite database path. Defaults to recon.db.",
    )
    return parser.parse_args()


def setup_logging() -> None:
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.FileHandler(LOG_FILE, encoding="utf-8"),
            logging.StreamHandler(),
        ],
    )


def load_dotenv_file(env_path: Path) -> None:
    if not env_path.exists():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if (
            len(value) >= 2
            and value[0] == value[-1]
            and value[0] in {"'", '"'}
        ):
            value = value[1:-1]
        os.environ.setdefault(key, value)


def getenv_or_default(cli_value: str, env_key: str, default: str) -> str:
    return (cli_value or os.getenv(env_key, default)).strip()


def parse_positive_int(value: str, env_key: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise ValueError(f"{env_key} must be an integer, got {value!r}") from exc
    if parsed < 0:
        raise ValueError(f"{env_key} must be >= 0, got {parsed}")
    return parsed


def normalize_domain(value: str) -> str:
    raw = value.strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        raw = urlsplit(raw).hostname or raw
    return raw.strip(".")


def normalize_hostname(value: str) -> str:
    candidate = value.strip()
    if not candidate:
        return ""
    if "://" in candidate:
        hostname = urlsplit(candidate).hostname
        return (hostname or "").lower().strip(".")

    parsed = urlsplit(f"//{candidate}")
    hostname = parsed.hostname or candidate.split()[0]
    return hostname.lower().strip(".")


def is_in_scope_hostname(hostname: str, target_domain: str) -> bool:
    host = normalize_hostname(hostname)
    return bool(host) and (
        host == target_domain or host.endswith(f".{target_domain}")
    )


def normalize_origin_url(url: str, target_domain: str) -> Optional[str]:
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    host = normalize_hostname(parsed.hostname or "")
    if not is_in_scope_hostname(host, target_domain):
        return None

    scheme = parsed.scheme.lower()
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    netloc = host if not port or port == default_port else f"{host}:{port}"
    return urlunsplit((scheme, netloc, "/", "", ""))


def should_keep_endpoint(path: str) -> bool:
    lowered = path.lower()
    return not any(lowered.endswith(ext) for ext in DEFAULT_STATIC_EXTENSIONS)


def normalize_url(url: str, target_domain: str) -> Optional[str]:
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    host = normalize_hostname(parsed.hostname or "")
    if not is_in_scope_hostname(host, target_domain):
        return None

    path = parsed.path or "/"
    if not should_keep_endpoint(path):
        return None

    scheme = parsed.scheme.lower()
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    netloc = host if not port or port == default_port else f"{host}:{port}"
    query_items = parse_qsl(parsed.query, keep_blank_values=True)
    normalized_query = urlencode(sorted(query_items), doseq=True)
    return urlunsplit((scheme, netloc, path, normalized_query, ""))


def sanitize_filename(value: str) -> str:
    safe = []
    for char in value:
        safe.append(char if char.isalnum() else "_")
    return "".join(safe).strip("_") or "artifact"


def load_config(args: argparse.Namespace) -> Config:
    env_file = Path(args.env_file)
    load_dotenv_file(env_file)

    target_domain = normalize_domain(
        getenv_or_default(args.target_domain, "TARGET_DOMAIN", "")
    )
    if not target_domain:
        raise ValueError("Missing required configuration: TARGET_DOMAIN or --target-domain")

    config = Config(
        target_domain=target_domain,
        ffuf_wordlist=Path(
            getenv_or_default(
                "",
                "FFUF_WORDLIST",
                str(DEFAULT_FFUF_WORDLIST),
            )
        ),
        ffuf_extensions=getenv_or_default(
            "",
            "FFUF_EXTENSIONS",
            "php,txt,bak,zip,env,conf,yaml,yml",
        ),
        ffuf_rate=parse_positive_int(os.getenv("FFUF_RATE", "150"), "FFUF_RATE"),
        ffuf_threads=parse_positive_int(
            os.getenv("FFUF_THREADS", "40"),
            "FFUF_THREADS",
        ),
        httpx_rate=parse_positive_int(os.getenv("HTTPX_RATE", "150"), "HTTPX_RATE"),
        dnsx_rate=parse_positive_int(os.getenv("DNSX_RATE", "150"), "DNSX_RATE"),
        katana_rate=parse_positive_int(os.getenv("KATANA_RATE", "100"), "KATANA_RATE"),
        nuclei_rate=parse_positive_int(os.getenv("NUCLEI_RATE", "100"), "NUCLEI_RATE"),
        webhook_url=os.getenv("WEBHOOK_URL", "").strip(),
        nuclei_severity=getenv_or_default(
            "",
            "NUCLEI_SEVERITY",
            os.getenv("NUCLEI_TEMPLATES", "high,critical"),
        ),
        ffuf_targets_limit=parse_positive_int(
            os.getenv("FFUF_TARGETS_LIMIT", "25"),
            "FFUF_TARGETS_LIMIT",
        ),
        retries=parse_positive_int(os.getenv("RETRIES", "2"), "RETRIES"),
        retry_delay=parse_positive_int(os.getenv("RETRY_DELAY", "3"), "RETRY_DELAY"),
        command_timeout=parse_positive_int(
            os.getenv("COMMAND_TIMEOUT", "600"),
            "COMMAND_TIMEOUT",
        ),
        webhook_retries=parse_positive_int(
            os.getenv("WEBHOOK_RETRIES", "2"),
            "WEBHOOK_RETRIES",
        ),
        output_root=Path(
            getenv_or_default(args.output_dir, "OUTPUT_DIR", str(OUTPUT_ROOT))
        ),
        db_path=Path(getenv_or_default(args.db_path, "DB_PATH", str(DB_PATH))),
        env_file=env_file,
    )
    return config


def init_db(conn: sqlite3.Connection) -> None:
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            status TEXT NOT NULL DEFAULT 'running',
            target_domain TEXT NOT NULL
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS subdomains (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL UNIQUE,
            first_seen_run_id INTEGER NOT NULL,
            first_seen_at TEXT NOT NULL,
            last_seen_run_id INTEGER NOT NULL,
            last_seen_at TEXT NOT NULL,
            FOREIGN KEY (first_seen_run_id) REFERENCES runs(id),
            FOREIGN KEY (last_seen_run_id) REFERENCES runs(id)
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS live_hosts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            host TEXT NOT NULL UNIQUE,
            first_seen_run_id INTEGER NOT NULL,
            first_seen_at TEXT NOT NULL,
            last_seen_run_id INTEGER NOT NULL,
            last_seen_at TEXT NOT NULL,
            FOREIGN KEY (first_seen_run_id) REFERENCES runs(id),
            FOREIGN KEY (last_seen_run_id) REFERENCES runs(id)
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS endpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            endpoint TEXT NOT NULL UNIQUE,
            first_seen_run_id INTEGER NOT NULL,
            first_seen_at TEXT NOT NULL,
            last_seen_run_id INTEGER NOT NULL,
            last_seen_at TEXT NOT NULL,
            FOREIGN KEY (first_seen_run_id) REFERENCES runs(id),
            FOREIGN KEY (last_seen_run_id) REFERENCES runs(id)
        )
        """
    )
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL UNIQUE,
            host TEXT NOT NULL,
            template_id TEXT NOT NULL,
            severity TEXT NOT NULL,
            matcher_name TEXT,
            matched_at TEXT,
            description TEXT,
            first_seen_run_id INTEGER NOT NULL,
            first_seen_at TEXT NOT NULL,
            last_seen_run_id INTEGER NOT NULL,
            last_seen_at TEXT NOT NULL,
            FOREIGN KEY (first_seen_run_id) REFERENCES runs(id),
            FOREIGN KEY (last_seen_run_id) REFERENCES runs(id)
        )
        """
    )
    conn.commit()


def start_run(conn: sqlite3.Connection, target_domain: str, started_at: str) -> int:
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO runs (started_at, target_domain, status) VALUES (?, ?, 'running')",
        (started_at, target_domain),
    )
    conn.commit()
    return int(cursor.lastrowid)


def finish_run(
    conn: sqlite3.Connection,
    run_id: int,
    finished_at: str,
    status: str,
) -> None:
    conn.execute(
        "UPDATE runs SET finished_at = ?, status = ? WHERE id = ?",
        (finished_at, status, run_id),
    )
    conn.commit()


def check_tool_exists(tool_name: str) -> bool:
    if shutil.which(tool_name):
        return True
    logging.warning("Tool not found: %s", tool_name)
    return False


def warn_and_continue(missing_tool: str, fallback_note: str) -> None:
    logging.warning(
        "Missing or unsupported tool '%s'. Continuing with fallback: %s",
        missing_tool,
        fallback_note,
    )


def run_command(
    command: Sequence[str],
    retries: int,
    retry_delay: int,
    timeout: int,
) -> CommandResult:
    attempts = 0
    last_result = CommandResult(stdout="", stderr="", returncode=1)
    while attempts <= retries:
        try:
            logging.info("Running command: %s", " ".join(command))
            proc = subprocess.run(
                list(command),
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout,
            )
            result = CommandResult(
                stdout=(proc.stdout or "").strip(),
                stderr=(proc.stderr or "").strip(),
                returncode=proc.returncode,
            )
            if proc.returncode == 0:
                return result
            last_result = result
            logging.error(
                "Command failed (attempt %s/%s): %s | stderr: %s",
                attempts + 1,
                retries + 1,
                " ".join(command),
                result.stderr,
            )
        except FileNotFoundError:
            return CommandResult(
                stdout="",
                stderr=f"Executable not found: {command[0]}",
                returncode=127,
            )
        except subprocess.TimeoutExpired as exc:
            last_result = CommandResult(
                stdout=(exc.stdout or "").strip(),
                stderr=f"Timed out after {timeout}s",
                returncode=124,
                timed_out=True,
            )
            logging.error(
                "Command timed out (attempt %s/%s): %s",
                attempts + 1,
                retries + 1,
                " ".join(command),
            )
        except Exception as exc:
            last_result = CommandResult(stdout="", stderr=str(exc), returncode=1)
            logging.error("Command execution error for %s: %s", " ".join(command), exc)

        attempts += 1
        if attempts <= retries:
            time.sleep(max(1, retry_delay * attempts))
    return last_result


def write_lines(path: Path, values: Iterable[str]) -> None:
    ordered = sorted({value for value in values if value})
    path.write_text("\n".join(ordered), encoding="utf-8")


def prepare_run_directory(output_root: Path, run_id: int, started_at: str) -> Path:
    safe_ts = started_at.replace(":", "-")
    run_dir = output_root / f"run_{run_id}_{safe_ts}"
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def run_subfinder(config: Config, run_dir: Path) -> Set[str]:
    if not check_tool_exists("subfinder"):
        warn_and_continue("subfinder", "subdomain enumeration stage skipped")
        return set()

    result = run_command(
        ["subfinder", "-silent", "-d", config.target_domain],
        retries=config.retries,
        retry_delay=config.retry_delay,
        timeout=config.command_timeout,
    )
    subdomains = {
        normalize_hostname(line)
        for line in result.stdout.splitlines()
        if is_in_scope_hostname(line, config.target_domain)
    }
    write_lines(run_dir / "subdomains.txt", subdomains)
    return subdomains


def parse_dnsx_output(output: str, target_domain: str) -> Set[str]:
    resolved = set()
    for line in output.splitlines():
        token = line.strip().split()[0] if line.strip() else ""
        if is_in_scope_hostname(token, target_domain):
            resolved.add(normalize_hostname(token))
    return resolved


def run_dnsx(config: Config, subdomains: Set[str], run_dir: Path) -> Set[str]:
    if not subdomains:
        return set()
    if not check_tool_exists("dnsx"):
        warn_and_continue(
            "dnsx",
            "using subfinder results directly for live host probing",
        )
        return subdomains

    input_file = run_dir / "subdomains_raw.txt"
    write_lines(input_file, subdomains)

    dnsx_commands = [
        ["dnsx", "-silent", "-l", str(input_file), "-rate", str(config.dnsx_rate)],
        ["dnsx", "-silent", "-l", str(input_file), "-rl", str(config.dnsx_rate)],
    ]
    for command in dnsx_commands:
        result = run_command(
            command,
            retries=config.retries,
            retry_delay=config.retry_delay,
            timeout=config.command_timeout,
        )
        if result.returncode != 0:
            continue
        resolved = parse_dnsx_output(result.stdout, config.target_domain)
        write_lines(run_dir / "resolved_hosts.txt", resolved)
        return resolved

    warn_and_continue(
        "dnsx",
        "resolution failed; using subfinder results directly for live host probing",
    )
    return subdomains


def parse_httpx_json_lines(output: str, target_domain: str) -> Set[str]:
    live_hosts: Set[str] = set()
    for line in output.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            logging.warning("Skipping malformed httpx JSON line.")
            continue
        candidate = str(record.get("url") or record.get("input") or "").strip()
        normalized = normalize_origin_url(candidate, target_domain)
        if normalized:
            live_hosts.add(normalized)
    return live_hosts


def parse_plain_urls(output: str, target_domain: str) -> Set[str]:
    normalized_urls = set()
    for line in output.splitlines():
        token = line.strip().split()[0] if line.strip() else ""
        normalized = normalize_origin_url(token, target_domain)
        if normalized:
            normalized_urls.add(normalized)
    return normalized_urls


def run_httpx(config: Config, resolved_hosts: Set[str], run_dir: Path) -> Set[str]:
    if not resolved_hosts:
        return set()
    if not check_tool_exists("httpx"):
        warn_and_continue(
            "httpx",
            "skipping live host detection and downstream host-based stages",
        )
        return set()

    input_file = run_dir / "resolved_hosts_input.txt"
    write_lines(input_file, resolved_hosts)

    httpx_commands = [
        [
            "httpx",
            "-silent",
            "-json",
            "-l",
            str(input_file),
            "-rate-limit",
            str(config.httpx_rate),
        ],
        [
            "httpx",
            "-silent",
            "-json",
            "-l",
            str(input_file),
            "-rl",
            str(config.httpx_rate),
        ],
        [
            "httpx",
            "-silent",
            "-l",
            str(input_file),
            "-rate-limit",
            str(config.httpx_rate),
        ],
        [
            "httpx",
            "-silent",
            "-l",
            str(input_file),
            "-rl",
            str(config.httpx_rate),
        ],
    ]

    for command in httpx_commands:
        result = run_command(
            command,
            retries=config.retries,
            retry_delay=config.retry_delay,
            timeout=config.command_timeout,
        )
        if result.returncode != 0:
            continue

        if "-json" in command:
            (run_dir / "httpx.jsonl").write_text(result.stdout, encoding="utf-8")
            live_hosts = parse_httpx_json_lines(result.stdout, config.target_domain)
        else:
            (run_dir / "httpx.txt").write_text(result.stdout, encoding="utf-8")
            live_hosts = parse_plain_urls(result.stdout, config.target_domain)
        write_lines(run_dir / "live_hosts.txt", live_hosts)
        return live_hosts
    return set()


def run_katana(config: Config, live_hosts: Set[str], run_dir: Path) -> Set[str]:
    if not live_hosts:
        return set()
    if not check_tool_exists("katana"):
        warn_and_continue("katana", "skipping crawling stage")
        return set()

    input_file = run_dir / "katana_hosts.txt"
    write_lines(input_file, live_hosts)
    katana_commands = [
        [
            "katana",
            "-silent",
            "-list",
            str(input_file),
            "-rate-limit",
            str(config.katana_rate),
            "-jc",
        ],
        [
            "katana",
            "-silent",
            "-list",
            str(input_file),
            "-rl",
            str(config.katana_rate),
            "-jc",
        ],
    ]
    for command in katana_commands:
        result = run_command(
            command,
            retries=config.retries,
            retry_delay=config.retry_delay,
            timeout=config.command_timeout,
        )
        if result.returncode != 0:
            continue
        endpoints = {
            normalized
            for normalized in (
                normalize_url(line, config.target_domain) for line in result.stdout.splitlines()
            )
            if normalized
        }
        (run_dir / "katana.txt").write_text(result.stdout, encoding="utf-8")
        write_lines(run_dir / "katana_endpoints.txt", endpoints)
        return endpoints
    return set()


def pick_high_value_targets(live_hosts: Set[str], limit: int) -> List[str]:
    priority_keywords = ("admin", "api", "dev", "stage", "staging", "portal", "auth")
    scored = []
    for url in sorted(live_hosts):
        hostname = normalize_hostname(url)
        score = 0
        score += 2 if url.startswith("https://") else 0
        score += sum(3 for keyword in priority_keywords if keyword in hostname)
        if hostname.count(".") > 2:
            score += 1
        scored.append((score, url))
    scored.sort(key=lambda item: (-item[0], item[1]))
    return [url for _, url in scored[:limit]]


def run_ffuf(config: Config, targets: List[str], run_dir: Path) -> Set[str]:
    if not targets:
        return set()
    if not check_tool_exists("ffuf"):
        warn_and_continue("ffuf", "skipping content discovery stage")
        return set()
    if not config.ffuf_wordlist.exists():
        warn_and_continue(
            "ffuf",
            f"wordlist not found at {config.ffuf_wordlist}; skipping content discovery stage",
        )
        return set()

    findings: Set[str] = set()
    for host in targets:
        output_file = run_dir / f"ffuf_{sanitize_filename(host)}.json"
        result = run_command(
            [
                "ffuf",
                "-u",
                f"{host.rstrip('/')}/FUZZ",
                "-w",
                str(config.ffuf_wordlist),
                "-mc",
                "200,204,301,302,307,401,403",
                "-rate",
                str(config.ffuf_rate),
                "-t",
                str(config.ffuf_threads),
                "-e",
                config.ffuf_extensions,
                "-ac",
                "-of",
                "json",
                "-o",
                str(output_file),
            ],
            retries=config.retries,
            retry_delay=config.retry_delay,
            timeout=config.command_timeout,
        )
        if result.returncode != 0 and not output_file.exists():
            continue
        if not output_file.exists():
            continue
        try:
            data = json.loads(output_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            logging.error("Failed parsing ffuf output for %s: %s", host, exc)
            continue

        for item in data.get("results", []):
            normalized = normalize_url(str(item.get("url", "")).strip(), config.target_domain)
            if normalized:
                findings.add(normalized)

    write_lines(run_dir / "ffuf_endpoints.txt", findings)
    return findings


def build_vulnerability_key(vuln: Dict[str, str]) -> str:
    return "|".join(
        [
            vuln.get("host", ""),
            vuln.get("template_id", ""),
            vuln.get("matcher_name", ""),
            vuln.get("matched_at", ""),
        ]
    )


def run_nuclei(config: Config, live_hosts: Set[str], run_dir: Path) -> List[Dict[str, str]]:
    if not live_hosts:
        return []
    if not check_tool_exists("nuclei"):
        warn_and_continue("nuclei", "skipping vulnerability scanning stage")
        return []

    input_file = run_dir / "nuclei_hosts.txt"
    output_file = run_dir / "nuclei.jsonl"
    write_lines(input_file, live_hosts)

    nuclei_commands = [
        [
            "nuclei",
            "-silent",
            "-l",
            str(input_file),
            "-severity",
            config.nuclei_severity,
            "-rate-limit",
            str(config.nuclei_rate),
            "-jsonl",
            "-o",
            str(output_file),
        ],
        [
            "nuclei",
            "-silent",
            "-l",
            str(input_file),
            "-severity",
            config.nuclei_severity,
            "-rl",
            str(config.nuclei_rate),
            "-jsonl",
            "-o",
            str(output_file),
        ],
    ]
    for command in nuclei_commands:
        result = run_command(
            command,
            retries=config.retries,
            retry_delay=config.retry_delay,
            timeout=config.command_timeout,
        )
        if result.returncode == 0:
            break
    if not output_file.exists():
        return []

    findings: List[Dict[str, str]] = []
    for line in output_file.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            logging.error("Failed parsing nuclei line: %s", exc)
            continue

        info = obj.get("info", {})
        host = normalize_origin_url(str(obj.get("host", "")).strip(), config.target_domain)
        matched_at_raw = str(obj.get("matched-at", "")).strip()
        matched_at = normalize_url(matched_at_raw, config.target_domain) or matched_at_raw
        finding = {
            "host": host or "",
            "template_id": str(obj.get("template-id", "")).strip(),
            "severity": str(info.get("severity", "unknown")).lower().strip(),
            "matcher_name": str(obj.get("matcher-name", "")).strip(),
            "matched_at": matched_at.strip(),
            "description": str(info.get("name", "")).strip(),
        }
        if finding["host"] and finding["template_id"]:
            findings.append(finding)
    return findings


def smart_diff(
    conn: sqlite3.Connection,
    run_id: int,
    now: str,
    results: ReconResults,
) -> Dict[str, object]:
    cursor = conn.cursor()

    def insert_or_refresh(table: str, column: str, values: Set[str]) -> Set[str]:
        new_items: Set[str] = set()
        for value in values:
            cursor.execute(
                f"""
                INSERT OR IGNORE INTO {table} (
                    {column},
                    first_seen_run_id,
                    first_seen_at,
                    last_seen_run_id,
                    last_seen_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (value, run_id, now, run_id, now),
            )
            if cursor.rowcount > 0:
                new_items.add(value)
            cursor.execute(
                f"UPDATE {table} SET last_seen_run_id = ?, last_seen_at = ? WHERE {column} = ?",
                (run_id, now, value),
            )
        return new_items

    new_subdomains = insert_or_refresh("subdomains", "domain", results.subdomains)
    new_live_hosts = insert_or_refresh("live_hosts", "host", results.live_hosts)
    new_endpoints = insert_or_refresh("endpoints", "endpoint", results.endpoints)

    new_vulnerabilities: List[Dict[str, str]] = []
    for vuln in results.vulnerabilities:
        unique_key = build_vulnerability_key(vuln)
        cursor.execute(
            """
            INSERT OR IGNORE INTO vulnerabilities (
                key,
                host,
                template_id,
                severity,
                matcher_name,
                matched_at,
                description,
                first_seen_run_id,
                first_seen_at,
                last_seen_run_id,
                last_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                unique_key,
                vuln["host"],
                vuln["template_id"],
                vuln["severity"],
                vuln.get("matcher_name", ""),
                vuln.get("matched_at", ""),
                vuln.get("description", ""),
                run_id,
                now,
                run_id,
                now,
            ),
        )
        if cursor.rowcount > 0:
            new_vulnerabilities.append(vuln)
        cursor.execute(
            """
            UPDATE vulnerabilities
            SET last_seen_run_id = ?, last_seen_at = ?, severity = ?, description = ?
            WHERE key = ?
            """,
            (
                run_id,
                now,
                vuln["severity"],
                vuln.get("description", ""),
                unique_key,
            ),
        )

    conn.commit()
    new_vulnerabilities.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(item.get("severity", "unknown"), 99),
            item.get("host", ""),
            item.get("template_id", ""),
        )
    )

    return {
        "new_subdomains": sorted(new_subdomains),
        "new_live_hosts": sorted(new_live_hosts),
        "new_endpoints": sorted(new_endpoints),
        "new_vulnerabilities": new_vulnerabilities,
    }


def generate_report(
    config: Config,
    run_id: int,
    started_at: str,
    diff: Dict[str, object],
    run_dir: Path,
) -> Path:
    report_path = run_dir / "report.json"
    report = {
        "run_id": run_id,
        "target_domain": config.target_domain,
        "timestamp": started_at,
        "new_subdomains": diff["new_subdomains"],
        "new_live_hosts": diff["new_live_hosts"],
        "new_endpoints": diff["new_endpoints"],
        "new_vulnerabilities": diff["new_vulnerabilities"],
    }
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report_path


def print_summary(diff: Dict[str, object], report_path: Path) -> None:
    high_crit = [
        vuln
        for vuln in diff["new_vulnerabilities"]
        if vuln.get("severity") in {"high", "critical"}
    ]
    print("\n===== Authorized Recon Summary =====")
    print(f"New subdomains      : {len(diff['new_subdomains'])}")
    print(f"New live hosts      : {len(diff['new_live_hosts'])}")
    print(f"New endpoints       : {len(diff['new_endpoints'])}")
    print(f"New high/critical   : {len(high_crit)}")
    print(f"Report path         : {report_path}")

    if high_crit:
        print("\nPrioritized vulnerabilities:")
        for vuln in high_crit:
            print(
                f"- [{vuln.get('severity', '').upper()}] {vuln.get('host')} | "
                f"{vuln.get('template_id')} | {vuln.get('description')}"
            )


def send_notification(config: Config, diff: Dict[str, object]) -> None:
    if not config.webhook_url:
        logging.info("WEBHOOK_URL not set; skipping notification.")
        return

    high_crit = [
        vuln
        for vuln in diff["new_vulnerabilities"]
        if vuln.get("severity") in {"high", "critical"}
    ]
    if (
        not diff["new_subdomains"]
        and not diff["new_live_hosts"]
        and not diff["new_endpoints"]
        and not high_crit
    ):
        logging.info("No new findings for notification.")
        return

    lines = [
        f"## Daily Recon Update - `{datetime.now(timezone.utc).isoformat()}`",
        f"- New subdomains: **{len(diff['new_subdomains'])}**",
        f"- New live hosts: **{len(diff['new_live_hosts'])}**",
        f"- New endpoints: **{len(diff['new_endpoints'])}**",
        f"- New high/critical vulns: **{len(high_crit)}**",
    ]
    if high_crit:
        lines.append("\n### Critical First")
        for vuln in high_crit[:10]:
            lines.append(
                f"- **{vuln.get('severity', '').upper()}** `{vuln.get('host')}` "
                f"`{vuln.get('template_id')}`"
            )

    payload = json.dumps(
        {"text": "\n".join(lines).strip(), "content": "\n".join(lines).strip()}
    ).encode("utf-8")
    request = Request(
        config.webhook_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "daily-recon/1.0"},
        method="POST",
    )

    attempts = 0
    while attempts <= config.webhook_retries:
        try:
            with urlopen(request, timeout=15) as response:
                status_code = getattr(response, "status", 200)
                if status_code >= 400:
                    raise HTTPError(
                        config.webhook_url,
                        status_code,
                        "Webhook returned an error",
                        hdrs=response.headers,
                        fp=None,
                    )
                logging.info("Webhook notification sent successfully.")
                return
        except (HTTPError, URLError, TimeoutError) as exc:
            logging.error(
                "Webhook notification failed (attempt %s/%s): %s",
                attempts + 1,
                config.webhook_retries + 1,
                exc,
            )
            attempts += 1
            if attempts <= config.webhook_retries:
                time.sleep(max(1, config.retry_delay * attempts))


def write_run_metadata(config: Config, run_dir: Path, run_id: int, started_at: str) -> None:
    metadata = {
        "run_id": run_id,
        "started_at": started_at,
        "target_domain": config.target_domain,
        "env_file": str(config.env_file),
        "db_path": str(config.db_path),
        "ffuf_wordlist": str(config.ffuf_wordlist),
    }
    (run_dir / "run_metadata.json").write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8",
    )


def main() -> int:
    setup_logging()
    args = parse_args()
    started_at = datetime.now(timezone.utc).isoformat()
    logging.info("Authorized recon started at %s", started_at)
    logging.info("Use this script only against assets you are explicitly authorized to assess.")

    conn: Optional[sqlite3.Connection] = None
    run_id = 0
    try:
        config = load_config(args)
        config.output_root.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(config.db_path)
        init_db(conn)
        run_id = start_run(conn, config.target_domain, started_at)
        run_dir = prepare_run_directory(config.output_root, run_id, started_at)
        write_run_metadata(config, run_dir, run_id, started_at)

        subdomains = run_subfinder(config, run_dir)
        resolved_hosts = run_dnsx(config, subdomains, run_dir)
        live_hosts = run_httpx(config, resolved_hosts, run_dir)

        katana_endpoints = run_katana(config, live_hosts, run_dir)
        ffuf_targets = pick_high_value_targets(live_hosts, config.ffuf_targets_limit)
        ffuf_endpoints = run_ffuf(config, ffuf_targets, run_dir)
        endpoints = katana_endpoints.union(ffuf_endpoints)

        vulnerabilities = run_nuclei(config, live_hosts, run_dir)

        results = ReconResults(
            subdomains=subdomains,
            live_hosts=live_hosts,
            endpoints=endpoints,
            vulnerabilities=vulnerabilities,
        )
        diff = smart_diff(conn, run_id, started_at, results)
        report_path = generate_report(config, run_id, started_at, diff, run_dir)
        print_summary(diff, report_path)
        send_notification(config, diff)
        finish_run(conn, run_id, datetime.now(timezone.utc).isoformat(), "completed")
        logging.info("Authorized recon finished. Report generated at %s", report_path)
        return 0
    except Exception as exc:
        logging.exception("Recon failed: %s", exc)
        if conn is not None and run_id:
            finish_run(conn, run_id, datetime.now(timezone.utc).isoformat(), "failed")
        return 1
    finally:
        if conn is not None:
            conn.close()


if __name__ == "__main__":
    raise SystemExit(main())
