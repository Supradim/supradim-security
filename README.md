<p align="center">
  <a href="https://supradim.com/">
    <img src="frontend/assets/supradim-logo.jpg" alt="supradim 超弦维度 — AI Security Workspace" width="180" />
  </a>
</p>

<h1 align="center">supradim Security</h1>

<p align="center">
  <strong>AI-native code scanning, authorized red teaming, and proof-backed vulnerability triage.</strong><br/>
  超弦维度 · 面向 AI 应用与工程团队的一体化安全工作台（Demo）
</p>

<p align="center">
  <a href="https://supradim.com/"><img alt="Website" src="https://img.shields.io/badge/Website-supradim.com-b8ff4e?style=flat-square&labelColor=0f130f" /></a>
  <img alt="Backend" src="https://img.shields.io/badge/Backend-FastAPI-009688?style=flat-square" />
  <img alt="Storage" src="https://img.shields.io/badge/Storage-SQLite-0f130f?style=flat-square" />
  <img alt="Frontend" src="https://img.shields.io/badge/Frontend-Vanilla%20ESM-b8ff4e?style=flat-square&labelColor=0f130f" />
  <img alt="Status" src="https://img.shields.io/badge/Status-Demo-blue?style=flat-square" />
</p>

---

## Screenshots

### Welcome
![supradim Security Welcome](docs/screenshots/01-welcome.png)

| Security Overview | Start Scan |
| :---: | :---: |
| ![Overview](docs/screenshots/02-overview.png) | ![Start Scan](docs/screenshots/03-start-scan.png) |

| Findings Triage | Red Teaming |
| :---: | :---: |
| ![Findings](docs/screenshots/04-findings.png) | ![Red Teaming](docs/screenshots/05-red-teaming.png) |

### Security Bot
![Security Bot](docs/screenshots/06-security-bot.png)

---

## Overview

`supradim Security` provides a focused security workspace that brings together:

- **Code Scanning**: Threat-model-driven repository scanning with configurable depth, focus threats, skills, and asynchronous execution timeline.
- **Authorized Red Teaming**: Domain ownership verification workflow (DNS TXT token) followed by external-perspective testing with reproducible HTTP evidence.
- **Unified Findings Triage**: Filter by severity, status, and source; inspect proof/evidence and proposed fix diffs; confirm, fix, or dismiss false positives with reasons.
- **Threat Catalog**: Built-in coverage for classic web risks (SQLi, IDOR, SSRF, XSS, Secrets) and AI/LLM threats (Indirect Prompt Injection, Insecure Tool Sandbox).
- **External Connections**: Simulated ingestion from Snyk, Semgrep, Burp Suite, and Dependabot into a single triage queue.
- **Security Bot**: Workspace-aware assistant that summarizes live posture (connected repos, scans, open critical findings, red team targets) and guides next steps.
- **Security Plugins**: Toggleable workflow modules for threat modeling, runtime validation, autofix, and LLM red teaming.

> **Note**: This repository is currently a runnable full-stack **demo** with simulated scan execution, DNS checks, and external imports backed by a local SQLite database. No external API keys are required.

---

## Quick Start

### Requirements
- Python 3.9+

### Install & Run

```bash
pip install -r requirements.txt
./run.sh
```

Or run Uvicorn directly:

```bash
python3 -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Open in your browser:
- **Web App**: `http://127.0.0.1:8000`
- **API Docs (Swagger UI)**: `http://127.0.0.1:8000/docs`

To reset the demo state back to initial onboarding, click the reset icon at the bottom-left of the sidebar (or `POST /api/setup/reset`).

---

## Architecture

```text
.
├── backend/
│   ├── __init__.py
│   ├── db.py          # SQLite schema, threat catalog, and seed data
│   └── main.py        # FastAPI REST API, async scan simulator, Security Bot logic
├── frontend/
│   ├── assets/
│   │   └── supradim-logo.jpg
│   ├── index.html     # App shell (single Security-only workspace sidebar)
│   ├── styles.css     # supradim light/obsidian/lime design system
│   ├── icons.js       # Inline SVG iconography
│   └── app.js         # Client router, state management, and views
├── requirements.txt
├── run.sh
└── README.md
```

---

## Key API Endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Service health check |
| `GET` | `/api/state` | Workspace snapshot (setup progress, counts, alerts, scans, connections) |
| `POST` | `/api/setup/git` | Connect or disconnect Git provider |
| `POST` | `/api/setup/repos` | Save target repositories |
| `POST` | `/api/setup/reset` | Reset local demo database to clean onboarding state |
| `GET` | `/api/scans` / `/api/scans/{id}` | List scans or fetch scan timeline and findings |
| `POST` | `/api/scans` | Start a new asynchronous security scan |
| `GET` | `/api/findings` | List findings with `severity`, `status`, `source` filters |
| `PATCH` | `/api/findings/{id}` | Triage finding (`open`, `confirmed`, `false_positive`, `fixed`) |
| `GET` | `/api/threats` | Query built-in threat catalog |
| `GET/POST` | `/api/redteam/targets` | List or register authorized red team targets |
| `POST` | `/api/redteam/targets/{id}/verify` | Simulate DNS TXT ownership verification |
| `POST` | `/api/redteam/targets/{id}/run` | Run simulated external red team test |
| `GET/POST` | `/api/connections` | Manage external tool integrations |
| `GET/PATCH` | `/api/plugins` | List or toggle security plugins |
| `GET/POST` | `/api/bot/messages` | Interact with the workspace-aware Security Bot |

---

## Security Notice

Red teaming workflows are strictly designed for **assets you own or have explicit written authorization to test**. Never run automated testing against unauthorized targets.

---

<p align="center">
  © 2026 <a href="https://supradim.com/">supradim (超弦维度)</a> · Also explore <a href="https://github.com/Supradim/Anti-Artex">Anti-Artex</a>
</p>
