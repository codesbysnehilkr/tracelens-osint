# TraceLens — Free OSINT Intelligence Workbench

A local, GUI-based **OSINT (Open-Source Intelligence)** workbench for investigating **email addresses** and **phone numbers** using **100% free** public intelligence sources — with zero paid APIs required.

> **Terminology note:** This tool uses **OSINT** (Open-Source Intelligence), not *OCSP* (Online Certificate Status Protocol, which checks TLS/SSL certificate revocation).

---

## Key Features (v2.0 — India-First Focus)

- **Built for Indian Users & College Demos:** Defaults to **India (`IN`, `+91`)**—accepts raw 10-digit mobile (`9876543210`), `0`-prefixed (`09876543210`), `+91`, Indian STD landlines, and `1800` toll-free numbers. Shows `Asia/Kolkata (IST, UTC+5:30)`, annotates **Vi (Vodafone Idea)**, **Reliance Jio**, **Bharti Airtel**, and **BSNL** allocations with **Indian MNP (Mobile Number Portability)** notes, classifies **`.ac.in` / `.edu.in` / `.gov.in` / Rediffmail / Zoho India / Yahoo India**, and queries **NIXI (`whois.nixiregistry.in`)** directly for `.in` domains.
- **Cross-Source Identity Correlation Graph:** Deterministically links observed `@handles`, display/real names, verified accounts, PGP keys, masked recovery hints, and breach disclosures into an interactive hover-highlighted SVG graph.
- **DPDP Act 2023 / GDPR / CCPA Erasure Studio:** Human-in-the-loop legal erasure drafts citing **India's DPDP Act, 2023 (§12 & §13)**, curated official account-deletion/privacy portal directory, safe `mailto:` launch, and SQLite 30-day response tracker (`drafted` → `sent` → `awaiting_reply` → `follow_up` → `removed`).
- **Browser Login CSV Domain Breach Audit:** Upload/paste Chrome, Brave, Edge, Firefox, or Bitwarden exports — **passwords, usernames, and notes are discarded immediately in memory**; only unique root domains are checked against the locally cached XposedOrNot public breaches catalog.
- **Editorial Intelligence Dossier Theme:** Crisp 1px architectural grid, warm archival contrast (*Obsidian* dark & *Archival Light*), single signal-orange accent (`#f06418`), tabular monospace metrics, zero blurred blobs or glassmorphism, and full `prefers-reduced-motion` support.
- **Official Indian Safety Pivots:** Links directly to **Sanchar Saathi** (`sancharsaathi.gov.in` — Chakshu fraud reporting & TAFCOP SIM audit), **TRAI**, **Truecaller Web**, and the **National Cyber Crime Portal** (`cybercrime.gov.in` / Helpline **1930**).
- **100% Free Architecture:** Every core check works out of the box with no API keys and zero paid plans. Optional free-tier API keys can be added inside the Settings screen to raise rate limits or enable live phone carrier lookups.
- **Honest & Safe Reporting:**
  - Never fabricates results or treats rate-limited/unavailable sources as "clean."
  - Breach and infostealer modules return metadata only (dates, breach names, exposed categories) — **never plaintext passwords**.
  - Holehe runs with `nopasswordrecovery` filtering to avoid sending noisy password-recovery alerts.
  - Explicit authorization confirmation checkbox before launching any scan.
- **Local Privacy & Persistence:**
  - Binds strictly to `127.0.0.1` (localhost only).
  - SQLite scan history & TTL response cache (`data/tracelens.db`), mask/reveal target toggle, and one-click history/cache deletion.
  - Optional free-tier API keys saved locally in gitignored `.env` (`chmod 600`).
- **Exports:** Download scans as **JSON**, formula-injection-safe **CSV**, or open a standalone **Printable HTML Report** (Save as PDF via browser print).

---

## Collector Sources

### Email Collectors
| Module | Cost / Key | Description |
| --- | --- | --- |
| Syntax, Provider & Disposable Check | Free (no key) | RFC-style validation, Gmail alias hint, built-in + `open.kickbox.com` disposable check |
| Domain DNS & Mail Security | Free (no key) | MX routing fingerprint, SPF, DMARC, common DKIM selectors, RDAP registration age (custom domains) |
| Domain WHOIS (`whois` CLI) | Free (built-in) | Runs system `whois` utility on custom domains (great for ccTLDs where RDAP is unavailable) |
| Domain TLS & OCSP (`openssl` CLI) | Free (built-in, opt-in) | Checks custom domain HTTPS cert chain, expiry, OCSP stapling & responder URI |
| XposedOrNot Breach Index | Free (no key) | Breach names, dates, industries, exposed data classes |
| LeakCheck Public Breach API | Free (no key) | Breach sources & exposed field categories (1 req/sec, no passwords) |
| Hudson Rock Cavalier OSINT | Free (no key) | Infostealer malware infection metadata (all credentials strictly excluded) |
| Gravatar Public Profile | Free (no key) | Gravatar v3 (SHA-256) + legacy MD5 profile & avatar detection |
| OpenPGP Keyserver Lookup | Free (no key) | `keys.openpgp.org` & Ubuntu SKS machine-readable index |
| GitHub Public Users & Commits | Free (no key; optional free PAT) | Public profiles & commit author references exposing the email |
| EmailRep.io | Free (no key; optional free key) | Reputation, suspiciousness, leak flags, associated social profiles |
| Service Registration Checks (`holehe`) | Free (no key) | Indicative registration signals across 115+ sites (`nopasswordrecovery` safe filter) |
| Socialscan Email Check (`socialscan`) | Free (no key) | Secondary open-source CLI checker across GitHub, Instagram, Twitter/X, Tumblr, Firefox |
| Sherlock Username Pivot (`sherlock`) | Free (no key, opt-in) | Checks the email's prefix handle across social networks (low confidence — verify manually) |
| Passive Search Dorks | Offline | Click-to-open search engine & free web-portal links (incl. Have I Been Pwned web link) |

### Phone Collectors
| Module | Cost / Key | Description |
| --- | --- | --- |
| Offline Telecom Metadata (`libphonenumber`) | Offline | E.164 / international / national / RFC3966 formats, region, original carrier, line type, timezones |
| Phone Service Presence (`ignorant`) | Free (no key) | Checks Amazon, Instagram & Snapchat registration signals without sending SMS alerts |
| PhoneInfoga Scanner (`phoneinfoga`) | Optional binary | Auto-detected if installed locally (e.g., Kali/Linux or standalone macOS binary); skipped cleanly otherwise |
| Veriphone / Abstract / Numverify | Optional free-tier key | Live line validation, current carrier, and VoIP/porting signals |
| Breach Coverage Notice & Pivot Dorks | Offline | Honest coverage gap note + multi-format Google/DuckDuckGo, spam-report, WhatsApp/Telegram reference links |

> **Why no HIBP v3 email API?** Have I Been Pwned's automated breach-by-email API requires a paid subscription. To stay 100% free, TraceLens queries **XposedOrNot**, **LeakCheck Public**, and **Hudson Rock Cavalier**, and includes a direct web link to `haveibeenpwned.com` for manual checks.

---

## Workflow

```mermaid
flowchart LR
    A["Input Email or Phone"] --> B["Validate & Normalize"]
    B --> C["Authorization Gate"]
    C --> D["Async Collector Pipeline (SSE)"]
    D --> E["Deduplicate & Explainable Scoring (0-100)"]
    E --> F["Remediation & SQLite Storage"]
    F --> G["GUI Dashboard & JSON/CSV/HTML Export"]
```

---

## Sharing & Packaging (Send to Anyone)

TraceLens never depends on hardcoded local paths, and your local `.venv/`, scan database (`data/`), and API keys (`.env`) are **never** included when packaged.

### Build the Shareable ZIP

```bash
python3 scripts/package_app.py
```

This creates `dist/TraceLens-1.0.0.zip` — a clean cross-platform archive containing source code, UI, launchers (`run.sh` / `run.bat`), Docker files, and tests.

> **Offline same-OS bundle (optional):** Run `python3 scripts/package_app.py --with-wheels` to embed Python packages inside `wheels/`. Note that native wheels (e.g., `pandas`, `numpy`, `pydantic-core`, `aiohttp`) are OS/CPU/Python-version specific, so for sharing across different OSes use the default ZIP or Docker.

### Building Standalone Executables (Windows `.exe` & macOS `.app`)

PyInstaller builds native executables for the OS it runs on (it cannot cross-compile a Windows `.exe` directly from macOS). TraceLens ships ready-to-use specs and automated builders for **both**:

1. **Windows `.exe` (`dist\TraceLens.exe`):**
   - On any Windows PC (with Python 3.10+), unzip `TraceLens-1.0.0.zip` and double-click **`scripts\build_exe.bat`**.
   - **No Windows PC?** Push this folder to a GitHub repo — the included **[.github/workflows/build-executables.yml](.github/workflows/build-executables.yml)** workflow builds both a real **`TraceLens.exe`** (on `windows-latest`) and **`TraceLens-macOS.zip`** (on `macos-latest`) as downloadable GitHub Actions artifacts!
2. **macOS `.app` / binary (`dist/TraceLens.app` & `dist/TraceLens`):**
   - Run **`./scripts/build_macos.sh`** (or double-click **`TraceLens-macOS.command`** to run directly from source without compiling).
3. **Notes on Frozen Executables:**
   - User history and `.env` keys are stored automatically in a writable folder (`%APPDATA%\TraceLens` on Windows, `~/Library/Application Support/TraceLens` on macOS) so the `.exe`/`.app` runs safely from any directory.
   - `socialscan` automatically falls back to in-process Python execution inside frozen builds; `holehe`, `ignorant`, DNS/RDAP, `libphonenumber`, and all free breach/profile APIs work natively. Heavy optional `sherlock` (`pandas`/`numpy`) and external `whois`/`openssl` CLIs are excluded from the compact `.exe` and degrade gracefully (or work in full when running from source / Docker).

### How the Recipient Runs It

1. **Docker (Recommended — identical on Mac, Windows & Linux):**
   Unzip, then run:
   ```bash
   docker compose up --build
   ```
   Bundles Python 3.12 + `whois` + `openssl` + `dnsutils` (`dig`) + `holehe` + `ignorant` + `socialscan` + `sherlock` cleanly inside a non-root container bound to `http://127.0.0.1:8000`.
2. **macOS / Linux (One-command launcher):**
   Unzip, then run:
   ```bash
   ./run.sh
   ```
   Automatically creates a fresh `.venv`, installs dependencies from `backend/requirements.txt` (or offline `wheels/` if present), starts on `http://127.0.0.1:8000`, and opens the browser.
3. **Windows (Double-click launcher):**
   Unzip and double-click `run.bat` (requires Python 3.10+). Creates a fresh `.venv`, installs dependencies, starts on `http://127.0.0.1:8000`, and opens the browser.

## Quick Start (Local Development)

```bash
chmod +x run.sh
./run.sh
```

Then open **http://127.0.0.1:8000** in your browser (or set `NO_BROWSER=1 ./run.sh`).

Or run manually:

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
.venv/bin/uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
```

## Running Tests

```bash
.venv/bin/pytest -q
```

Tests use mocked HTTP responses and temporary SQLite databases so they run cleanly offline without hitting external APIs.

---

## Ethical & Legal Disclaimer

TraceLens is intended strictly for **authorized security assessments**, **auditing your own email/phone identifiers**, and **educational cybersecurity research**. Do not use it to harass, stalk, dox, or investigate individuals without explicit permission. Respect applicable laws including India's **Information Technology Act, 2000** (Sections 43, 66 & 72A) and **Digital Personal Data Protection (DPDP) Act, 2023**, as well as third-party terms of service.
