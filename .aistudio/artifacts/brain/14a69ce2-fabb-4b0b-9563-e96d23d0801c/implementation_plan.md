# Anti-Capitalist Software License (v 1.4) Transition & GitHub Republishing Plan

Replaces the MIT license across Sovereign Sentinel with the official **Anti-Capitalist Software License (v 1.4)** (`https://anticapitalist.software/`), aligns package metadata and repository documentation with its terms, and provides exact Git history-rewrite instructions to republish cleanly on GitHub.

## User Review & Critical Decisions

> [!IMPORTANT]
> The following licensing and republishing choices were confirmed during clarification:

- **Confirmed Copyright Attribution**: Use `Copyright © 2026 Ollama AI Security Sentinel Contributors` with zero personal identifiers.
- **Confirmed Republishing Workflow**: Rewrite the initial GitHub commit history using `git commit --amend` and force-push (`--force-with-lease`) so the public repository reflects ACSL v1.4 from its first commit without leaving an earlier permissive MIT commit in history.
- **Confirmed Documentation Scope**: Set `"license": "SEE LICENSE IN LICENSE"` in package metadata and update the project README with a clear summary of ACSL v1.4 terms and the exact force-push republishing commands.

> [!WARNING]
> **Rewriting Git History**: Force-pushing (`git push --force-with-lease`) overwrites commit history on GitHub. Friends who already cloned the earlier MIT commit will need to re-clone or run `git fetch && git reset --hard origin/main` afterward. Because AI Studio cannot push directly to your private GitHub remote, you will apply or download the updated repository files and run the provided Git commands on your machine.

---

## 1. Overview & Core Concept

- **What It Does**: Transitions Sovereign Sentinel from permissive open-source (`MIT`) to the non-capitalist source-available **Anti-Capitalist Software License (v 1.4)**, granting free use to individuals laboring for themselves, non-profits, educational institutions, and worker-owned cooperatives while prohibiting corporate/capitalist exploitation and law enforcement/military use.
- **Target Audience**: Friends, independent researchers, students, and non-profit/cooperative defenders cloning the repository from GitHub.
- **Key Value**: Preserves clean zero-PII hygiene while aligning legal licensing, package metadata, and repository commit history with your licensing intent.

---

## 2. User Experience & Repository Presentation

- **Key User & Maintainer Flows**:
  1. **Visitor Inspection on GitHub**: Anyone browsing the repository sees `ANTI-CAPITALIST SOFTWARE LICENSE (v 1.4)` recognized clearly at the top level of the license file alongside an explicit summary and link in the README.
  2. **Package Installer Compliance**: Standard Node/Bun tooling recognizes `"license": "SEE LICENSE IN LICENSE"` rather than misreporting an OSI MIT license.
  3. **Maintainer Republishing Flow**: You replace the project files locally (or download the updated workspace archive), verify no local SQLite database (`data/`) or environment secrets (`.env`) are staged, amend the commit, and force-push to GitHub cleanly.
- **Visual & UI Posture**: Zero disruption to the web console interface itself; license updates stay cleanly within repository metadata and documentation.

---

## 3. Key Product Decisions & Trade-Offs

- **Decision 1 — Exact Verbatim ACSL v1.4 Text with `SEE LICENSE IN LICENSE`**:
  - *Chosen Approach*: Embed the unmodified official text of `ANTI-CAPITALIST SOFTWARE LICENSE (v 1.4)` verbatim (fixing only spacing around line wraps without altering any legal clause) and declare `"license": "SEE LICENSE IN LICENSE"` in package metadata.
  - *Why*: ACSL is intentionally not an OSI-approved SPDX license (`MIT`/`Apache-2.0`); using npm's standard `SEE LICENSE IN LICENSE` string avoids SPDX validation warnings while pointing tools directly to the authoritative license file.
  - *Alternatives Considered*: Dual-licensing or modifying the header name — avoided to preserve legal clarity and zero personal information.
- **Decision 2 — Initial Commit Amendment (`git commit --amend`) + `--force-with-lease`**:
  - *Chosen Approach*: Document exact commands for amending the root commit (plus handling multi-commit squash if needed) and pushing with `--force-with-lease`, paired with a `git status --ignored` privacy check.
  - *Why*: Ensures no stale MIT commit lingers in GitHub's commit log while avoiding accidental overwrites if unexpected remote commits exist.
  - *Alternatives Considered*: Plain `--force` push or new commit on top of MIT history — passed over because an additional commit leaves MIT grants visible in git history.

---

## 4. Technical Architecture & Republishing Flow *(Technical Reference)*

```
┌────────────────────────────────────────────────────────────────────────┐
│              Workspace License & Metadata Synchronization              │
│  1. Replace license text with ACSL v1.4 (2026 Contributors)            │
│  2. Set package license field to "SEE LICENSE IN LICENSE"              │
│  3. Update README with ACSL summary + history-rewrite guide            │
└───────────────────────────────┬────────────────────────────────────────┘
                                │ Privacy & Build Verification
                                ▼
┌────────────────────────────────────────────────────────────────────────┐
│               Local Git Privacy Check & Commit Rewrite                 │
│  1. Verify data/ and .env remain untracked (`git status --ignored`)    │
│  2. Stage updated license, package metadata, and README                │
│  3. Amend commit (`git commit --amend --no-edit`)                      │
└───────────────────────────────┬────────────────────────────────────────┘
                                │ Safe Force Push
                                ▼
┌────────────────────────────────────────────────────────────────────────┐
│                  GitHub Remote History Synchronization                 │
│  • Execute `git push --force-with-lease origin main`                   │
│  • Confirm GitHub repository header displays updated LICENSE & README  │
└────────────────────────────────────────────────────────────────────────┘
```

- **State & Verification**: Run full TypeScript/Vite compilation checks after updating package metadata to ensure zero regressions before handing over the final archive and exact Git republishing commands.
