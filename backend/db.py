import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

DB_PATH = os.path.join(os.path.dirname(__file__), "security_demo.db")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


THREAT_ALERTS = [
    {
        "id": "CVE-2026-143945",
        "severity": "critical",
        "title": "CVE-2026-143945: Node.js remote code execution in V8 JSON parser",
        "summary": "Specially crafted deeply nested JSON payloads can trigger memory corruption during deserialization in unpatched Node.js runtimes.",
        "affected": "Node.js 20.x < 20.19.2, 22.x < 22.15.1",
        "published": "2026-12-22",
    },
    {
        "id": "CVE-2026-118042",
        "severity": "high",
        "title": "NemesIIS: Pre-Authentication Remote Code Execution in Microsoft IIS",
        "summary": "Header parsing flaw allows unauthenticated attackers to execute arbitrary code when custom rewrite modules are enabled.",
        "affected": "IIS 10.0 with URL Rewrite",
        "published": "2026-12-20",
    },
    {
        "id": "ADV-2026-0918",
        "severity": "high",
        "title": "LLM Agent indirect prompt injection via retrieved Markdown links",
        "summary": "Autonomous agents rendering untrusted tool output can be hijacked to exfiltrate repository secrets through image markdown beacons.",
        "affected": "Agentic coding & RAG pipelines",
        "published": "2026-12-19",
    },
]

AVAILABLE_REPOS = [
    {
        "id": "acme/web-portal",
        "name": "acme/web-portal",
        "language": "TypeScript",
        "branch": "main",
        "description": "Customer dashboard and API gateway",
        "last_commit": "2h ago",
    },
    {
        "id": "acme/payments-api",
        "name": "acme/payments-api",
        "language": "Python",
        "branch": "main",
        "description": "Billing webhooks, invoices, and Stripe sync",
        "last_commit": "5h ago",
    },
    {
        "id": "acme/ai-assistant",
        "name": "acme/ai-assistant",
        "language": "Python",
        "branch": "main",
        "description": "Internal LLM copilot with tool-calling runtime",
        "last_commit": "1d ago",
    },
    {
        "id": "acme/infra-terraform",
        "name": "acme/infra-terraform",
        "language": "HCL",
        "branch": "main",
        "description": "Kubernetes clusters, IAM roles, and ingress rules",
        "last_commit": "3d ago",
    },
]

SEED_THREATS = [
    {
        "id": "THR-001",
        "name": "SQL Injection",
        "category": "Injection",
        "severity": "critical",
        "cwe": "CWE-89",
        "description": "Untrusted input concatenated directly into SQL queries, enabling data exfiltration or authentication bypass.",
    },
    {
        "id": "THR-002",
        "name": "Broken Access Control (IDOR)",
        "category": "Auth & Access",
        "severity": "high",
        "cwe": "CWE-639",
        "description": "Missing ownership or role verification on object endpoints allows horizontal or vertical privilege escalation.",
    },
    {
        "id": "THR-003",
        "name": "Server-Side Request Forgery (SSRF)",
        "category": "Network",
        "severity": "high",
        "cwe": "CWE-918",
        "description": "Server fetches attacker-controlled URLs, exposing internal metadata services and private APIs.",
    },
    {
        "id": "THR-004",
        "name": "Indirect Prompt Injection",
        "category": "AI / LLM",
        "severity": "high",
        "cwe": "LLM01",
        "description": "Malicious instructions embedded in retrieved documents or tool responses hijack agent behavior.",
    },
    {
        "id": "THR-005",
        "name": "Hardcoded Secrets & Tokens",
        "category": "Supply Chain",
        "severity": "medium",
        "cwe": "CWE-798",
        "description": "API keys, webhook secrets, or database credentials committed directly to source control or config files.",
    },
    {
        "id": "THR-006",
        "name": "Node.js V8 JSON Parser RCE",
        "category": "Runtime CVE",
        "severity": "critical",
        "cwe": "CVE-2026-143945",
        "description": "Vulnerable Node.js runtime version susceptible to crafted nested JSON payloads during deserialization.",
    },
    {
        "id": "THR-007",
        "name": "Cross-Site Scripting (Stored XSS)",
        "category": "Injection",
        "severity": "medium",
        "cwe": "CWE-79",
        "description": "Unsanitized user content rendered into HTML DOM executes arbitrary scripts in victim sessions.",
    },
    {
        "id": "THR-008",
        "name": "Insecure Tool Execution Sandbox",
        "category": "AI / LLM",
        "severity": "critical",
        "cwe": "LLM06",
        "description": "Agent shell or code-execution tools run without strict allowlists or filesystem boundaries.",
    },
]

SEED_PLUGINS = [
    {
        "id": "plugin-threat-model",
        "name": "Threat Model Architect",
        "category": "Planning",
        "description": "Builds a repo-specific threat model from routes, auth middleware, and data flows before scanning.",
        "enabled": 1,
    },
    {
        "id": "plugin-runtime-validator",
        "name": "Runtime PoC Validator",
        "category": "Validation",
        "description": "Replays high and critical findings in an isolated sandbox to attach reproducible proof and drop false positives.",
        "enabled": 1,
    },
    {
        "id": "plugin-pr-autofix",
        "name": "PR Autofix Assistant",
        "category": "Remediation",
        "description": "Generates minimal patch diffs and opens review-ready pull requests for confirmed findings.",
        "enabled": 0,
    },
    {
        "id": "plugin-llm-redteam",
        "name": "LLM Prompt Red Teamer",
        "category": "AI Security",
        "description": "Tests agentic apps for indirect prompt injection, tool abuse, and system prompt leakage.",
        "enabled": 1,
    },
]

INITIAL_BOT_MESSAGES = [
    {
        "role": "bot",
        "content": "Hi, I'm Supradim Security Bot.",
    },
    {
        "role": "bot",
        "content": "I monitor your security posture, triage findings with reproducible proof, and suggest the next highest-leverage action.",
    },
    {
        "role": "bot",
        "content": "Current snapshot: built-in threat catalog is loaded, no Git provider or repositories are connected yet, and there are no scans or findings. What would you like to start with?",
    },
]


def init_db(force_reset: bool = False) -> None:
    conn = get_conn()
    cur = conn.cursor()

    if force_reset:
        for tbl in [
            "setup_state",
            "threats",
            "scans",
            "findings",
            "redteam_targets",
            "connections",
            "plugins",
            "bot_messages",
        ]:
            cur.execute(f"DROP TABLE IF EXISTS {tbl}")

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS setup_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            git_connected INTEGER DEFAULT 0,
            git_provider TEXT DEFAULT '',
            selected_repos TEXT DEFAULT '[]',
            bot_visited INTEGER DEFAULT 0,
            free_redteam_available INTEGER DEFAULT 1
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS threats (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            cwe TEXT NOT NULL,
            description TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            repos TEXT NOT NULL,
            depth TEXT NOT NULL,
            scan_type TEXT NOT NULL,
            focus_threats TEXT NOT NULL,
            skill TEXT DEFAULT '',
            validation_skill TEXT DEFAULT '',
            scope_note TEXT DEFAULT '',
            status TEXT NOT NULL,
            progress INTEGER DEFAULT 0,
            findings_count INTEGER DEFAULT 0,
            timeline TEXT DEFAULT '[]',
            created_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            source TEXT NOT NULL,
            source_ref TEXT DEFAULT '',
            asset TEXT NOT NULL,
            cwe TEXT DEFAULT '',
            summary TEXT NOT NULL,
            evidence TEXT NOT NULL,
            proposed_fix TEXT NOT NULL,
            dismiss_reason TEXT DEFAULT '',
            created_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS redteam_targets (
            id TEXT PRIMARY KEY,
            domain TEXT NOT NULL,
            scope_notes TEXT DEFAULT '',
            dns_token TEXT NOT NULL,
            verified INTEGER DEFAULT 0,
            status TEXT NOT NULL,
            findings_count INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            last_run_at TEXT DEFAULT ''
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS connections (
            id TEXT PRIMARY KEY,
            provider TEXT NOT NULL,
            name TEXT NOT NULL,
            status TEXT NOT NULL,
            imported_count INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS plugins (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT NOT NULL,
            enabled INTEGER DEFAULT 0
        )
        """
    )

    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS bot_messages (
            id TEXT PRIMARY KEY,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )

    # Seed setup state if empty
    cur.execute("SELECT COUNT(*) as cnt FROM setup_state")
    if cur.fetchone()["cnt"] == 0:
        cur.execute(
            "INSERT INTO setup_state (id, git_connected, git_provider, selected_repos, bot_visited, free_redteam_available) VALUES (1, 0, '', '[]', 0, 1)"
        )

    # Seed threats
    cur.execute("SELECT COUNT(*) as cnt FROM threats")
    if cur.fetchone()["cnt"] == 0:
        cur.executemany(
            "INSERT INTO threats (id, name, category, severity, cwe, description) VALUES (?, ?, ?, ?, ?, ?)",
            [
                (t["id"], t["name"], t["category"], t["severity"], t["cwe"], t["description"])
                for t in SEED_THREATS
            ],
        )

    # Seed plugins
    cur.execute("SELECT COUNT(*) as cnt FROM plugins")
    if cur.fetchone()["cnt"] == 0:
        cur.executemany(
            "INSERT INTO plugins (id, name, category, description, enabled) VALUES (?, ?, ?, ?, ?)",
            [
                (p["id"], p["name"], p["category"], p["description"], p["enabled"])
                for p in SEED_PLUGINS
            ],
        )

    # Seed initial bot messages
    cur.execute("SELECT COUNT(*) as cnt FROM bot_messages")
    if cur.fetchone()["cnt"] == 0:
        now = utc_now()
        for msg in INITIAL_BOT_MESSAGES:
            cur.execute(
                "INSERT INTO bot_messages (id, role, content, created_at) VALUES (?, ?, ?, ?)",
                (str(uuid.uuid4())[:8], msg["role"], msg["content"], now),
            )

    conn.commit()
    conn.close()


def row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return dict(row)


def parse_json_field(val: str, default: Any) -> Any:
    try:
        return json.loads(val)
    except Exception:
        return default
