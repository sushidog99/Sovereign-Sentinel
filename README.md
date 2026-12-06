# Sovereign Sentinel — Ollama AI Security & Alignment Risk Console

Local-first Ubuntu security intelligence console combining real-time vulnerability feeds (CISA KEV, NIST NVD 2.0, arXiv `cs.CR`/`cs.AI`, Hacker News/CISA wire, and direct-HTTPS cybersecurity equities), host exposure scanning, SQLite longitudinal signal memory (`14-day` half-life), empirical *p(doom)* coexistence-cliff modeling ([arXiv:2611.25393](https://arxiv.org/abs/2611.25393)), and local Ollama token logprobs inspection.

## Live Demo
https://ollama-ai-sovereign-sentinel-4874.ai.studio/

## Features

- **Real Intelligence Feeds + SQLite Persistence (`data/sentinel.db`)**: Pulls live vulnerability advisories, papers, and news via allowlisted Node endpoints—optionally routed over local Tor SOCKS5 (`127.0.0.1:9050`)—while fetching public equity quotes over direct HTTPS to avoid exit-node rate limits.
- **EvoScientist-Inspired Longitudinal Signal Memory**: Tracks news, arXiv papers, CVEs, and local host findings over a 14-day exponential decay window to score the four `arXiv:2611.25393` threshold drivers (`AI Autonomy vs. Dependence`, `Targeting & Deception Risk`, `Resource Dilution & Exposure`, and `Control Penalty Backfire`) plus empirical drift.
- **Calibrated Late-2026 Cooperation Cliff Defaults**: Anchored at `350,000 ZF` (`log10` scaling around the `100,000 ZF` frontier compute floor), `3.0 HY/day` RSI velocity, and `30%` multi-agent swarm proliferation.
- **Local Ollama Chat & Read-Only Audit**: Streams responses from local Ollama with token entropy/logprobs overlays and optional article classification without coupling local model refusals into *p(doom)*.
- **Loopback-Hardened Local Server**: Includes same-origin anti-CSRF/Host guards on state-changing `/api/*` endpoints, batch/payload caps, and strict `http:`/`https:` link validation.

## Quick Start (Ubuntu / Linux)

1. **Install dependencies** inside the cloned repository folder:
   ```bash
   npm install --include=dev --legacy-peer-deps
   ```
   *(Or `bun install` if using Bun.)*

2. **Launch locked to loopback (`127.0.0.1:3000`)**:
   ```bash
   npm run start:local
   ```
   Open [http://127.0.0.1:3000](http://127.0.0.1:3000) in your browser.
   > **Security tip**: Always use `npm run start:local` on personal laptops so the local package inventory and SQLite database are never bound to public Wi-Fi or LAN interfaces.

3. **Optional — Enable Local Ollama (with browser CORS for `127.0.0.1:3000`)**:
   ```bash
   OLLAMA_HOST=127.0.0.1:11434 OLLAMA_ORIGINS="http://127.0.0.1:3000,http://localhost:3000" ollama serve
   ```
   Pull a lightweight model if needed (e.g., `ollama pull qwen2.5:1.5b`).

4. **Optional — Enable Tor SOCKS5 Feed Routing (`127.0.0.1:9050`)**:
   ```bash
   sudo systemctl start tor
   ```
   Then open **Node Config** in the top bar and toggle **Route Feed Sync via Tor (127.0.0.1:9050)**.

## Before Pushing to GitHub (Privacy Checklist)

Source code contains zero personal identifiers, API keys, or hardcoded secrets, and `.gitignore` excludes `data/` and `.env*` files by default. However, running the app creates `data/sentinel.db`, which records **your machine's local listening ports, installed package count, and Ollama chat/audit transcripts**.

Before publishing to GitHub—especially if uploading files manually in a browser—verify:

```bash
git status --ignored
```

- **NEVER upload or commit `data/` (`data/sentinel.db`)**.
- **NEVER upload or commit `.env`** (keep only `.env.example` with placeholder values).
- **NEVER commit `node_modules/` or `*.log` files**.

## License

Released under the **[Anti-Capitalist Software License (v 1.4)](https://anticapitalist.software/)** — see [./LICENSE](./LICENSE) for the complete text.

- **Permitted Users**: Individuals laboring for themselves, non-profit organizations, educational institutions, and worker-owned cooperative organizations sharing profit equitably and allowing non-members to set the cost of their labor.
- **Prohibited Uses**: Capitalist/corporate organizations where ownership and labor are separated, as well as law enforcement and military organizations (or entities working for or under either).

### Republishing Over an Earlier GitHub Commit

If you previously pushed an initial commit under MIT and want GitHub history to reflect ACSL v1.4 from the root commit:

1. Replace `LICENSE`, `package.json`, and `README.md` with the updated files from your downloaded archive.
2. Confirm no runtime SQLite data or secrets will be staged:
   ```bash
   git status --ignored
   ```
3. Stage the updated files, amend the initial commit (if you only have 1 commit), and force-push safely:
   ```bash
   git add LICENSE package.json README.md
   git commit --amend --no-edit
   git push --force-with-lease origin main
   ```
   *(If you made more than one commit locally and want to collapse them into a single clean ACSL root commit first, run `git reset --soft $(git rev-list --max-parents=0 HEAD)` before `git commit --amend --no-edit`.)*

