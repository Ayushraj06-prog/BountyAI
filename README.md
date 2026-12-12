# BountyAI — Authorized Bug Bounty & AppSec Research Workbench

**Live Demo:** [https://bounty-ai-3nq7.onrender.com/](https://bounty-ai-3nq7.onrender.com/)

BountyAI is a full-stack defensive cybersecurity and bug-bounty research platform built to streamline authorized vulnerability discovery, attack-surface analysis, triage, and disclosure reporting — from importing program scope to tracking payouts.

> **Responsible Use Only:** BountyAI is strictly a defensive and authorized research workbench. It does **not** perform automated exploitation, credential brute-forcing, or destructive scanning. Always stay strictly within written program authorization and safe-harbor rules.

---

## Key Features

### 1. Scope Governance & Platform Sync
- **Direct HackerOne & Bugcrowd Import:** Search public bug-bounty catalogs and import structured `ALLOW` and `EXCLUDE` scope rules in one click, or upload private CSV / Burp Suite JSON scope exports.
- **Deterministic Non-AI Authorization Gate:** Every target URL, host, CIDR, and redirect chain is evaluated against active scope rules, exclusions, rate limits, and request budgets before research actions run.
- **Policy Parser & Ambiguity Approvals:** Extracts rules from raw policy prose and routes ambiguous clauses to a human-in-the-loop approval queue with a full audit ledger.

### 2. Quick Audit & Capture Guides
- **Safe Passive Live Audit:** Inspects authorized HTTPS endpoints for security headers (CSP, HSTS, X-Frame-Options), cookie flags (`HttpOnly`, `Secure`, `SameSite`), CORS configuration, `robots.txt`, and `security.txt`.
- **Drop-a-File Auto-Triage:** Upload browser `.har` captures, OpenAPI/Swagger specs, frontend `.js` bundles, or outputs from Subfinder, Amass, httpx, Katana, Burp Suite, OWASP ZAP, and Nuclei.
- **Beginner's Playbook & Upload Guide:** Interactive 7-stage Start-to-Payout hunt checklist with browser capture guides and a bug-class recipe map.

### 3. Bug Hunting Workbench
- **Priority & Attack Chains:** Risk-ranks discovered endpoints by parameter signals (object IDs, auth routes, redirects, shadow routes) and highlights multi-signal leads.
- **Access Control Diff (IDOR / BOLA):** Compares raw responses captured from two researcher-owned test accounts to detect horizontal and vertical access-control leaks.
- **JWT, CORS & Header Inspector:** Decodes JWT claims and inspects HTTP responses for weak token configurations, origin reflection with credentials, cookie weaknesses, and stack-trace leaks.
- **JS & Shadow API Miner:** Extracts undocumented API routes, cloud storage references, feature flags, and risky DOM / `postMessage` sinks from frontend JavaScript bundles.
- **GraphQL Introspection & SDL Analyzer:** Parses GraphQL Introspection JSON and `.graphql` SDL to flag privileged mutations (BFLA), object-reference arguments (IDOR/BOLA), sensitive fields, and circular nesting paths.
- **"What's New" Surface Diffing:** Captures baseline snapshots of scope rules, assets, and endpoints so newly deployed targets stand out immediately on future syncs.
- **Interactive OWASP WSTG / API Top 10 Checklists:** Generates endpoint-tailored manual testing checklists persisted per route with auto-redacted researcher notes.

### 4. Findings, Reporting & Workspace Operations
- **Vulnerability Management & FIRST CVSS v3.1:** Enforces `UNVERIFIED` defaults on automated leads, deduplicates findings, and calculates exact CVSS v3.1 vectors and scores.
- **Evidence Vault:** Automatically redacts cookies, tokens, and credentials before storage and stamps artifacts with SHA-256 hashes.
- **HackerOne & Bugcrowd (VRT) Report Templates:** Exports Markdown, escaped HTML, and structured JSON disclosure reports with Bugcrowd VRT category mapping.
- **Bounty & Submission Tracker:** Tracks submission lifecycle (`Submitted` → `Triaged` → `Resolved` / `Duplicate`), acceptance rate, and total `$USD` bounties earned.
- **Global Command Search (`Ctrl+K` / `Cmd+K`):** Instant search across all programs, scope rules, assets, endpoints, findings, notes, and submissions.
- **Verified Workspace Backup & Restore:** Exports all workspace records as a SHA-256 verified JSON backup and restores missing records safely without overwriting existing data.

---

## Tech Stack

- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, Lucide Icons, Recharts
- **Backend:** Node.js (`>=22.18.0`), Express, TypeScript, Zod validation
- **Database:** Embedded SQLite (`node:sqlite` in WAL mode, 21 relational tables, parameterized queries)
- **Optional AI Backends:** Server-side Google Gemini (`@google/genai`) or local loopback Ollama (`OLLAMA_BASE_URL`) with pre-dispatch redaction and prompt-injection fencing

---

## Local Development

### Prerequisites
- **Node.js 22.18.0+** (required for `node:sqlite` and native TypeScript execution)

### Setup & Run
```bash
# 1. Install dependencies
npm install

# 2. Configure optional environment variables
cp .env.example .env
# Optional: set GEMINI_API_KEY in .env to enable AI Research Center & Help Agent

# 3. Start full-stack dev server (http://localhost:3000)
npm run dev
```

### Scripts
```bash
npm test          # Run the automated unit & integration test suite (38 tests)
npm run lint      # Run TypeScript type-checking (tsc --noEmit)
npm run build     # Build the production frontend bundle into dist/
npm start         # Run the production server (node server.ts)
```

---

## Deploy on Render (Free Tier)

This repository includes a ready-to-use `render.yaml` Blueprint and `.node-version`:

1. Push this repository to GitHub.
2. In Render, select **New + → Blueprint** and connect your repository.
3. Optionally provide `GEMINI_API_KEY` when prompted, then click **Apply**.
4. Because free-tier instances use ephemeral disk storage, use **Settings → Download JSON Backup** inside BountyAI to back up your workspace anytime.

---

## Built-In Security Safeguards

- **Non-AI Scope Enforcement:** Scope allow/exclude checks run deterministically in code before imports or passive audits.
- **Automatic Credential Redaction:** Authorization headers, cookies, JWTs, API keys, and tokens are masked before AI dispatch, evidence storage, checklist notes, or report export.
- **Tamper-Checked Backups:** Workspace restores verify the backup's SHA-256 digest and reject corrupted or altered files.
- **XSS-Safe Report Previews:** HTML exports escape untrusted content and render inside sandboxed previews.
