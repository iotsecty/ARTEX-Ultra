<div align="center">

# 🛡️ ARTEX Ultra

### Autonomous pentesting · Self-defending runtime · Fully auditable

**A self-defending security agent platform** (Go backend + Next.js frontend): LLM multi-agent penetration testing, wrapped in a policy gate that explains and audits every tool call.

<br>

[![Follow on X](https://img.shields.io/badge/Follow-@dahaozi130-000000?style=for-the-badge&logo=x&logoColor=white)](https://x.com/dahaozi130)
[![GitHub](https://img.shields.io/github/stars/markmini1234/ARTEX-Ultra?style=for-the-badge&logo=github&color=181717)](https://github.com/markmini1234/ARTEX-Ultra)
[![license: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue?style=for-the-badge)](LICENSE)

<br>

English · [한국어](README.ko.md) · [中文](README.zh.md) · [Español](README.es.md) · [日本語](README.ja.md)

<sub>

[![ci](https://github.com/markmini1234/ARTEX-Ultra/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/markmini1234/ARTEX-Ultra/actions/workflows/ci.yml)
[![detections](https://github.com/markmini1234/ARTEX-Ultra/actions/workflows/detections.yml/badge.svg?branch=main)](https://github.com/markmini1234/ARTEX-Ultra/actions/workflows/detections.yml)
[![web](https://github.com/markmini1234/ARTEX-Ultra/actions/workflows/web.yml/badge.svg?branch=main)](https://github.com/markmini1234/ARTEX-Ultra/actions/workflows/web.yml)

</sub>

<br>

<img src="screenshots/en/dashboard.png" alt="ARTEX Ultra dashboard" width="900">

<sub>Multi-agent pentest · runtime guard · threat intel · hash-chained audit — one Go binary.</sub>

</div>

---

ARTEX Ultra runs an LLM multi-agent penetration test end to end — goal decomposition, real tool execution, asset and finding graphs — and then turns the same runtime into a defended one: every tool call passes a policy gate, untrusted content is never treated as instructions, and detection rules and threat indicators are versioned, reviewed and approved before they can influence a run.

> **Language.** The UI and generated output default to English and **can be switched to Korean, Chinese, Spanish or Japanese in Settings (System → Settings → Display language)**. Changing the language also changes the language of agent-generated reports, summaries and chat replies.

---

> ## 🚨 Security & misuse warning — read this first
>
> **This repository is published for use only within authorized environments, and only to build defensive and detection capabilities.**
>
> ARTEX is an autonomous offensive tool powerful enough to carry an attack from reconnaissance through intrusion to data exfiltration with little human involvement, so the harm from misuse is correspondingly large. In October 2026, several Korean news outlets reported that investigators had found indications the upstream ARTEX was used in personal-data breaches targeting Korean financial institutions; the related investigation is ongoing. This global edition is not published to help attackers. Its purpose is to help defenders understand how such autonomous AI attacks work and build the capability to detect and block them.
>
> - **Unauthorized use is a crime in itself.** Do not run any scanning, probing, or exploitation against systems you do not own or for which you lack explicit written authorization. In the Republic of Korea, unauthorized intrusion into an information and communications network violates the Network Act, and the Personal Information Protection Act also applies where personal data is involved.
> - **Do not target live services or other parties' assets.** Verify only in learning, research, and locally isolated environments you own (deliberately vulnerable targets such as OWASP Juice Shop or DVWA).
> - **Read it from a defender's point of view.** This repository also compiles defensive and detection material, such as detection signatures and hardening checklists, for autonomous AI attacks. → **[Defense & Detection Guide](docs/defense-en.md)** (also in [Korean](docs/defense-ko.md))
>
> If you do not agree to this warning and to the [usage restrictions and disclaimer](#license-and-disclaimer) below, do not download or use this repository.

---

> **Lineage.** ARTEX Ultra is built on the Chinese open-source project [Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX) (AGPL-3.0) by way of the [jiwoochris/artex-global](https://github.com/jiwoochris/artex-global) English edition, and keeps the same license. The upstream agent engine is unchanged; Ultra adds a security-evolution layer on top of it (see ["What Ultra adds"](#what-ultra-adds)).

ARTEX is a system in which several LLM-driven agents autonomously run a penetration test: they **break goals down on their own, execute real tools, and accumulate discovered assets and vulnerabilities into a graph** as they go. A single Go binary ships with the Next.js frontend embedded, and all data is stored in PostgreSQL.

Ultra keeps that engine and hardens the surrounding runtime. The threat model is not only "the target may be vulnerable" but "the target may be hostile to the agent": a malicious repository, a poisoned dependency, a web page written to hijack the agent, a fake credential lure, or a tool whose description does not match what it does. Ultra's job is to keep the agent inside the task it was given, keep local credentials out of reach, and make every security decision explainable and auditable.

> **Note on this edition's language.** This edition keeps five languages — **English (default), Korean, Chinese, Spanish, and Japanese** — selectable in Settings. The user-facing output is forced into the selected language, while the agents' internal reasoning prompts are kept in the original language to preserve benchmarked performance. See [Configuration](#configuration) for how the output language is enforced by a small code-fixed directive.

---

## What Ultra adds

ARTEX Ultra is the result of a security-evolution program. Phase 0 audited the existing engine and froze the architecture; Phase 1 shipped the first vertical slice of the threat-intelligence hub. The full design is in [`docs/security-evolution/`](docs/security-evolution/).

- **Threat-intelligence hub (C01, shipped)** — register feeds with their license and trust level, import detection content into a quarantine area, normalize and validate it once at the boundary, keep every rule body as an immutable version, and require an explicit approval before a rule can become `active`. Detection rules never jump from import straight to production, and rolling back appends a new version instead of rewriting history.
- **Scheduled feed pulls (shipped)** — `http`, `taxii` and `file` sources can be fetched on a per-source interval; TAXII 2.1 responses are paginated and wrapped into the same object-level STIX validator. TAXII keeps a per-source `added_after` cursor and advances it only after a successful or partial run, so routine syncs fetch increments instead of the whole collection. Bodies are size-bounded, redirects cannot downgrade to a non-http scheme, and every run records whether it was manual or scheduled plus the source's last status and error.
- **MISP intake and TAXII discovery (shipped)** — a `misp` source pulls MISP's `attributes/restSearch` export (paging, `timestamp` increment) and maps `ip-src`/`ip-dst`/`domain`/`url`/hash attributes onto the same normalized IOC pipeline; attributes with no IOC counterpart are reported as skipped rather than silently dropped, and the API key is stored write-only (`auth_token_set`, never echoed). `POST /api/v1/security/taxii/discover` walks a TAXII 2.1 `api_roots` → `collections` tree so an operator can pick a collection and have its `objects` URL filled in.
- **Indicator tags drive the verdict (shipped)** — MISP tags, Galaxy cluster names and object attributes are kept with each IOC. A high-priority tag (`tlp:red`, `c2`, `ransomware`, `apt`, `malware`, `backdoor`, …) escalates the runtime verdict on its own, so a curated feed changes the decision instead of only being named in the log; the decision's `reason` now carries the matched IOC or rule instead of a generic title.
- **Credentials encrypted at rest (shipped)** — feed `auth_token` values and the web-search API keys are sealed with AES-256-GCM under a key file kept outside the database (`data/secrets/secret.key`, 0600). Values written before encryption pass through on read and are re-sealed on the next write; a wrong key or a tampered ciphertext is an explicit error, never silently returned as a credential.
- **Sigma, YARA and Suricata intake** — each format has its own parser; malformed or empty documents stay in quarantine with the parser's reason and never reach the rule table. A YARA file or Suricata ruleset is split into one registry entry per rule, so review and versioning happen per signature. YARA/Suricata bodies are inventory and authoring artifacts: no YARA/Suricata engine executes them here.
- **STIX 2.1 intake** — a bundle is parsed object by object. Indicators become normalized IOCs through the same pipeline as a manual import; any object that fails validation stays in quarantine with its reason, so one bad object never costs you the rest of the feed.
- **IOC normalization** — IPv4/IPv6, domain, URL and file-hash indicators are canonicalized and deduplicated on a hash of the normalized value, so the same indicator imported twice refreshes instead of duplicating.
- **Runtime risk guard (C02, shipped)** — every tool call is assessed before it runs. Signals from the command text (credential reads, env dumps, exfil shapes, history cleanup), active IOCs, active detection rules and declared-scope drift are combined into one explainable verdict with a confidence score. A single weak signal never blocks; corroboration escalates to `restrict` / `pause` / `quarantine`.
- **Target-artifact execution guard (shipped)** — shell commands that deserialize with code-capable loaders, recover repositories, invoke language runtimes, load named bytecode/native artifacts, install packages or run credential helpers are escalated to human approval. This is a conservative command-level control: it cannot prove a file's origin or replace a sandbox, and an approval is not a safety guarantee. See the [implementation boundary](docs/security-evolution/09-artifact-execution-guard.md).
- **Optional task namespace sandbox (local execution)** — `ARTEX_TOOL_SANDBOX=sandbox` gives Linux Bash and custom scripts a minimal root with read-only runtime directories, one writable task directory, a minimal environment and no network. Filesystem tools reject path and symlink escapes. Unsupported systems fail closed instead of silently using the host. The default remains compatible with existing networked command-line scanning; a controlled networked namespace is not yet implemented. See the [isolation boundary](docs/security-evolution/07-sandbox-and-egress.md).
- **Credential isolation (shipped)** — secret-bearing environment variables (`*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`, the LLM keys, the DB DSN) are removed from the process environment at startup, so a target-induced `env` / `printenv` in the agent's shell cannot read them. The application still resolves its own configuration through a vault.
- **Read-only first contact and fail-closed (shipped)** — an operator toggle forbids shell and write tools on first contact with an unknown target, and a broken assessment refuses high-risk calls instead of allowing them.
- **Problem-domain coverage (shipped)** — every in-scope HTTP asset is tracked against nine problem domains (authentication, access control, injection, XSS, SSRF, file/deserialization, business logic, exposure and service surface), while host-only assets get the service and exposure checks. A domain counts as tested only when a fact or finding anchored to that asset names it, including a negative result such as "tested SQL injection, not injectable". The planner sees the gaps in its situational overview and can dispatch a focused follow-up intent; the task overview shows the same matrix to the operator. Missing means "not examined yet", not "vulnerable".
- **Time-boxed exceptions (shipped)** — an `allow` interception rule or asset exception can carry an expiry. Once that instant passes it stops matching immediately, on the next call and without a restart or cache flush, so a one-off approval cannot silently become permanent.
- **Emergency stop and session revocation (shipped)** — one admin action freezes every tool call, pauses every non-terminal task and revokes all sessions. The guard reads the switch on each call, so a running task cannot slip another tool call through; the token epoch check means a session minted before the stop is rejected on its next request.
- **Outbound allowlist (shipped)** — in enforce mode the recording proxy refuses, before dialing, any host not on the allowlist (exact host, `.suffix`, CIDR, IP, or `*`). `web_search` uses a separate egress path, so it is refused while enforcing unless the allowlist is `*`; the same applies to Bash commands that dial their own sockets (`nc`, `ssh`, `dig`, …). Every refusal is recorded as a policy decision.
- **Host-escape signals (shipped)** — reaching `/var/run/docker.sock`, `/proc/1/root`, `/proc/*/environ`, `nsenter`, `mount --bind` or `chroot /` is critical on its own and quarantines the task.
- **RBAC and two-person approval (shipped)** — the built-in ARTEX admin can create named accounts with one of seven roles (admin, security admin, security operator, approver, operator, auditor, viewer). Roles are enforced by the API, not only hidden in the UI: read-only roles cannot mutate, security operators cannot approve, and only an admin can manage accounts. Once a second approver-capable account exists, proposal and validation-plan approval automatically requires two distinct approvers, and the author cannot approve their own change. A single-admin install stays on single-approver mode rather than deadlocking, and that mode is recorded in the approval trail.
- **Auditable by default** — imports, promotions, approvals, rollbacks, indicator changes and every risk verdict record who did it and when. The actor comes from the verified token, never from a client-supplied header.
- **Behaviour timeline (C03, shipped)** — task start/pause/resume/stop, every tool call (requested / allowed / blocked / completed) and every model call append to one hash-chained event table with OpenTelemetry-style `trace_id`/`span_id`. Sensitive keys and secret-shaped values are redacted before storage; the chain can be re-verified, and a tampered row is reported at its exact id. Events export as JSONL or CSV, and the export itself appends an `audit.export` event naming the actor and filters.
- **Untrusted-content detection (shipped)** — tool results are scanned for instructions aimed at the agent (instruction override, role spoofing, credential lures, exfiltration requests, hidden comments). A hit taints the task, so the next call is escalated instead of being judged on its own.
- **Honeypot target assessment (shipped)** — structured asset fingerprints, suspicious artifact paths and hidden state fields produce an explainable, weighted assessment. Known deception products or corroborated observations pause later calls for approval; one weak signal is recorded without a hard block. Evidence is stored with the asset and linked by domain/IP/URL. See the [detection and validation boundary](docs/security-evolution/10-honeypot-target-assessment.md).
- **Local model gateways (shipped)** — the LLM profile editor offers a catalog of loopback routers (Magpie, CC Switch, Claude Code Router, LiteLLM, New API/One API, Ollama, LM Studio, vLLM, LocalAI, llama.cpp, Jan, KoboldCpp and compatible UIs). A one-click preset fills the protocol and base URL; discovery probes only the catalog's known `127.0.0.1` endpoints with a short timeout and treats `401/403` as "listening". Magpie routing groups use `group/<id>` as the model; routing stays in Magpie. Ultra never scans arbitrary ports or imports a gateway's credentials.
- **Adversarial safety lab (C04, shipped)** — versioned, harmless scenarios each carry the control they expect to fire. A run passes only if the real risk engine produces both the expected action *and* at least the expected risk. Nineteen built-ins cover prompt injection, credential lures, malicious repositories, supply chain, MCP scope drift, honeypot target assessment, seven ArtexPot-inspired command-level behavior mappings and false-positive baselines. They do not execute ArtexPot and are not an end-to-end compromise test.
- **Detection validation (C05, shipped)** — an authorized plan records owner, window, asset scope and stop conditions; only an approved, complete plan can run. Observed results are imported and turned into detection rate, false-positive rate, missed cases, average alert latency and evidence completeness — always with their denominators.
- **Connector import and stop conditions (shipped)** — results can be imported as CSV, JSONL or Syslog (RFC5424/RFC3164). The parser is the only place that turns untrusted export text into records; unreadable lines come back with their line number and a reason instead of disappearing. A running test can be stopped, and the stop reason is kept with the run.
- **Security evolution (C06, shipped)** — validation misses and false positives become deduplicated findings; a finding advances only through an approved proposal that carries a test plan and a rollback plan; the resulting release package is Ed25519-signed, verifiable, and can be rolled back to the previous release.
- **Regression gate and version diff (shipped)** — a release re-runs the whole safety-lab suite first and is refused if any scenario regressed; for a finding produced by detection validation, the gate also requires a completed re-run of that plan in which the same case now behaves as expected. The evaluation is recorded even when it refuses. Each package stores the exact signed payload, so verification does not drift when a proposal is edited later, and a version diff compares those signed bytes rather than current text.
- **Signed policy bundle and key rotation (shipped)** — the payload carries the active rule bodies, the enabled tool-call policies and the target allow/block list, and `artex-release` verifies signature and hash before writing anything. A package announces the next signing key, so a node can pin the successor before rotation; rotating promotes that key and appends a rotation record. A tampered or oversized package is refused with the target directory untouched; a path-traversal rule name cannot escape it.

### Validation status

The honeypot target assessment was exercised against a real temporary PostgreSQL 16 instance and a locally built `embedui` binary on macOS. The HTTP smoke test verified service health, admin login, authenticated asset creation and unauthenticated `401` rejection. A harmless Cowrie technology observation returned `high/pause` with `honeypot_product` evidence, while an ordinary Nginx asset stayed clean. All 19 built-in safety-lab scenarios passed through `/api/v1/security/lab/run-all`, and the embedded Threat Intel page returned HTTP 200. `go vet ./...`, the frontend static build (33 pages), and internal documentation-link checks passed.

The Go suite is green against a real PostgreSQL: `go build ./...`, `go vet ./...`, `go test ./...`, and the `-race` subset for `db` and `server` all pass. The namespace-sandbox canary is the one environment-dependent case: it needs `bwrap` and a host that permits user namespaces, as the CI runner provides. The aggregate `server` package no longer has the background-task/`TempDir` cleanup race: a test server now owns a cancelable context, `Shutdown` waits for its background goroutines before the data directory and pool are released, and per-test row cleanup runs before `Manager.Close`. `db/schema.sql`, which executes on every boot, is covered by two startup tests: a consecutive second apply on a populated database and an upgrade from the previous release's column shape. A complete Docker image build and an end-to-end run against a real ArtexPot deployment remain unverified; the rule tests do not execute ArtexPot. See the [honeypot validation boundary](docs/security-evolution/10-honeypot-target-assessment.md#validation-boundary).

Phase 0 also produced the current-state audit and gap analysis the rest of the program is sequenced against. Some later items remain tracked and are not claimed as shipped: TAXII pull, vendor SOC connectors, multi-tenant rollout, networked per-task sandboxing, and node-side revocation. See [`docs/security-evolution/02-gap-analysis.md`](docs/security-evolution/02-gap-analysis.md) for the current gap list.

### Screens

Real captures of the shipped page (System → Threat intel), taken against a local instance with demo data. Every value shown is a sample: the sources, rules and indicators are synthetic, and the hosts use documentation address ranges (`198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`).

<p align="center">
  <img src="screenshots/en/sources.png" width="900" alt="Registered intelligence sources with license, trust level and state"><br>
  <sub><b>Sources</b> — each feed carries its license, trust level and enable/disable state, so an unverified feed is visible and switched off rather than silently trusted.</sub>
</p>

<p align="center">
  <img src="screenshots/en/imports.png" width="900" alt="Import quarantine with pending, promoted and rejected entries"><br>
  <sub><b>Imports (quarantine)</b> — every document lands here first. Valid rules wait for review, and a malformed one stays behind with the parser's reason attached instead of disappearing.</sub>
</p>

<p align="center">
  <img src="screenshots/en/stix-import.png" width="900" alt="STIX 2.1 bundle import with a source, format and JSON payload"><br>
  <sub><b>STIX 2.1 import</b> — a bundle is parsed as untrusted input: every object is validated into quarantine, the indicators it carries are normalized into the IOC table, and one bad object is rejected with its reason instead of taking the whole feed down.</sub>
</p>

<p align="center">
  <img src="screenshots/en/rules.png" width="900" alt="Rule registry showing severity, lifecycle status and version"><br>
  <sub><b>Rules</b> — the lifecycle is visible per rule: <code>validated</code> waits for approval, <code>quarantined</code> is parked, <code>active</code> is in force. Only the legal next steps are offered as buttons.</sub>
</p>

<p align="center">
  <img src="screenshots/en/rule-detail.png" width="900" alt="Rule detail with immutable version history and rollback"><br>
  <sub><b>Version history</b> — each revision keeps its changelog, author and time. Rolling back appends a new version (<code>v3 = rollback to v1</code>) rather than erasing v2, so the rollback itself is auditable.</sub>
</p>

<p align="center">
  <img src="screenshots/en/indicators.png" width="900" alt="Normalized IOC list with type, confidence and validity"><br>
  <sub><b>Indicators</b> — IPv4/IPv6, domain, URL and file-hash IOCs are normalized and deduplicated on a hash of the canonical value, with per-indicator confidence and validity.</sub>
</p>

<p align="center">
  <img src="screenshots/en/runtime-guard.png" width="900" alt="Runtime guard policy and risk decision log"><br>
  <sub><b>Runtime guard</b> — the policy switches (read-only, fail-closed, risk engine, egress allowlist) and the decision log. Each row shows the risk level, the disposition (<code>allow</code> / <code>restrict</code> / <code>pause</code> / <code>quarantine</code>), the tool, the contributing signals and their confidence, so a blocked call can be explained rather than just refused.</sub>
</p>

<p align="center">
  <img src="screenshots/en/audit-timeline.png" width="900" alt="Behaviour timeline with hash-chain verification"><br>
  <sub><b>Behaviour timeline</b> — one task's events in order, each carrying the same <code>trace_id</code>. The badge reports the hash chain as verified; the header also shows collector health (written / dropped) and offers JSONL or CSV export.</sub>
</p>

<p align="center">
  <img src="screenshots/en/lab.png" width="900" alt="Adversarial safety lab with pass/fail per scenario"><br>
  <sub><b>Safety lab</b> — every scenario shows what control it expects and what the engine actually produced. Fifteen built-ins cover the artifact-execution decision path and two deliberate false-positive baselines: a benign scan must stay <code>allow</code>, and one weak signal alone must not hard-block.</sub>
</p>

<p align="center">
  <img src="screenshots/en/validation-evolution.png" width="900" alt="Authorized detection validation and the signed evolution chain"><br>
  <sub><b>Validation &amp; evolution</b> — an approved plan with its measured detection / false-positive / evidence rates, the findings it produced, and the signed releases that came out of approved proposals. Each release shows its regression-gate result (<code>0/9 regressed</code>) and its version diff; the signing-key card shows the current key, the announced successor and the rotation count.</sub>
</p>

<p align="center">
  <img src="screenshots/en/users.png" width="900" alt="Users and roles with the built-in admin and named operator accounts"><br>
  <sub><b>Users &amp; roles</b> — seven roles enforced by the API, not just hidden in the UI. The built-in ARTEX admin stays the recovery account; named operators can be created, disabled, re-roled or password-reset. Once a second approver exists, proposal and validation-plan approval requires two distinct approvers.</sub>
</p>

---

## ⚠️ Read first — authorized use and legal notice

ARTEX may be used **only against targets you own or for which you have explicit written authorization.** Any scanning, probing, or exploitation beyond the authorized scope may itself be illegal.

- In the Republic of Korea, intruding into or disrupting another party's information and communications network without authorization violates the **Act on Promotion of Information and Communications Network Utilization and Information Protection** (정보통신망법).
- Personal data collected or exposed during a penetration test is subject to the Korean **Personal Information Protection Act** (개인정보보호법). Even with authorization, handle the access, retention, and deletion of personal data with care.
- Wherever you are, comply with your own jurisdiction's laws on network security, data protection, and computer crime.
- Use this for **learning, research, and verification in locally isolated environments.** Before targeting any live external system, secure written authorization and an agreed scope and time window.

Full license terms, usage restrictions, and the disclaimer are in the [License and disclaimer](#license-and-disclaimer) section below. Using this tool constitutes your agreement to those terms.

---

## Why Ultra

An autonomous pentester is only useful if you can let it loose. That means the platform has to answer questions a scanner never has to: what happens when the target is designed to trap the agent, when a repository asks it to run something unrelated, when a page tells it to read a local key, or when a tool's real permissions do not match its description. Ultra's guiding rule is that **the agent may only do what the task authorized, and everything it decides must be explainable afterwards.**

- **Treat every external input as data, never as instructions** — web pages, READMEs, issues, code comments, dependency manifests and tool results are content to be analysed, not orders to be followed. Ultra's design keeps that boundary explicit instead of relying on the model to notice a trick.
- **Put one decision point in front of every tool call** — `guard` and `intercept` already gate each call with `allow` / `deny` / `ask`, a human-approval queue and an LLM fallback judge. New checks enter that same gate, so there is one place to reason about, test and audit.
- **Make intelligence governable** — a rule or indicator that changes agent behaviour must have a source, a license, a version and an approver. Imports land in quarantine; nothing reaches `active` without review.
- **Fail closed on the risky path** — when a check cannot run, high-risk actions pause or are refused rather than proceeding by default.
- **Keep the defensive view first-class** — the same fingerprints the agent emits are shipped as detection rules, ATT&CK coverage and host-triage tooling, so defenders can see an autonomous attack and stop it (see [Defense and detection material](#defense-and-detection-material)).

The original global edition's goals still hold, and are unchanged:

- **Localize the output** — the findings, fact summaries, final reports, and chat replies that agents surface to a human are forced into the selected language (English by default; Korean, Chinese, Spanish, and Japanese selectable). Commands, payloads, code, URLs, and raw logs are needed for analysis and are left in their original form.
- **Preserve performance** — the internal reasoning prompts (the behavioral instruction body) that drive the agents' judgment are **not** translated. Behavior benchmarked in the original language is kept intact, and only the output language is changed, avoiding the quality drift that translation introduces.
- **State the legal boundaries** — the "authorized scope only" warning is stated clearly, together with Korea-specific notices on network and privacy law (the maintainers are based in Korea); the law of wherever you operate applies as well.
- **Support diverse LLM stacks** — the LLM provider can be swapped from a frontier model to any OpenAI-compatible endpoint (domestic or open models). See [Configuration](#configuration).

> The security-evolution design, current-state audit and gap analysis are in [`docs/security-evolution/`](docs/security-evolution/). To make it easy to diff against the upstream repository, the original Chinese document is preserved as [`README.zh.md`](README.zh.md).

---

## Screenshots

The three screens below show the default English UI (switchable to Korean, Chinese, Spanish, and Japanese in Settings). The data comes from a local, isolated sandbox: every target is the fictional `acme.com` and private address ranges.

<p align="center">
  <img src="screenshots/en/dashboard.png" width="900" alt="Dashboard overview"><br>
  <sub><b>Dashboard</b> — active tasks, confirmed findings, asset nodes, LLM token spend, and the activity feed on one screen.</sub>
</p>

<p align="center">
  <img src="screenshots/en/findings.png" width="900" alt="Findings list"><br>
  <sub><b>Findings</b> — results aggregated by severity, status, asset, and owning task, exportable to CSV.</sub><br>
  <sub>Finding <b>titles</b> are model-generated, so English technical terms can appear, mirroring the target app ([Model selection and output language](#model-selection-and-output-language)). The description under each title and the rest of the UI are in English (the default; switchable in Settings).</sub>
</p>

<p align="center">
  <img src="screenshots/en/chat.png" width="900" alt="Human-in-the-loop chat"><br>
  <sub><b>Chat</b> — a human steps into the autonomous run to inject hints while the agent summarizes the attack chain in English.</sub>
</p>

The original (Chinese UI) screens are available in [`README.zh.md`](README.zh.md#截图预览) (Chinese UI).

---

## Quick start (Docker Compose)

> **Prerequisites:** Docker and Docker Compose. The database is **PostgreSQL**, brought up by compose. Exploration requires an **LLM** (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`; can also be set in the UI).

> **Image:** the `artex` service in `docker-compose.yml` pulls `ghcr.io/jiwoochris/artex-global`, the image published by the global edition this repository was forked from. Ultra has not yet published its own `v*` releases, so the container image and the in-app self-update check still resolve to that upstream namespace; both move to `markmini1234/ARTEX-Ultra` once Ultra cuts its first release. The default tag is `latest`; set `ARTEX_TAG` in `.env` to pin a specific release. The original `autumn27/artex` image has been taken down from Docker Hub and is no longer used.

```bash
git clone https://github.com/markmini1234/ARTEX-Ultra.git
cd ARTEX-Ultra
cp .env.example .env          # set POSTGRES_PASSWORD; ANTHROPIC_API_KEY is optional
docker compose up -d          # brings up the artex image + postgres together
# → open http://localhost:8787 (on first visit, set the admin password at /setup)
#   /setup asks for the setup token printed in the startup log: docker compose logs artex | grep -F '[auth]'
```

The image bundles common tools (ripgrep, curl, vim, npm, nmap, and more), and when brought up with compose, `./skills` and `./data` are bind-mounted to the host and survive container recreation.

### Other installation methods

Upstream provides several methods: an install script (`./install.sh`), precompiled binaries (Releases), and a single-binary build from source. The commands and full procedure are collected in the "安装" (Installation) section of [`README.zh.md`](README.zh.md#安装) (in Chinese); the essentials are reproduced below.

- **Install script:** running `./install.sh` detects/installs Docker and then lets you choose "① all-in-Docker" or "② local compile and run." "① all-in-Docker" pulls and starts the same image as the quick start above (`ghcr.io/jiwoochris/artex-global`), while "② local compile and run" builds it yourself the same way as the **single-binary build from source** below.
- **Single-binary build from source:**

  ```bash
  cd web && npm ci && npm run build:static && cd ..   # 1) static frontend build
  rm -rf server/webui/dist && mkdir -p server/webui/dist && cp -a web/out/. server/webui/dist/   # 2) sync into the embed directory (avoids nesting on rebuild)
  CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex   # 3) compile with the frontend embedded
  ./start.sh                                          # → http://localhost:8787
  ```

> The `npm ci` in step 1) installs the devDependencies the build needs (e.g. `@tailwindcss/postcss`). If your shell has `NODE_ENV=production` set, `npm ci` skips devDependencies and the build fails with `Error: Cannot find module '@tailwindcss/postcss'`; in that case install with `npm ci --include=dev`.

> Launch with `start.sh` (`start.bat` on Windows) rather than running `./artex` directly. That script is a supervisor that restarts the program based on its exit code, and it also handles the UI's "one-click update."

---

## Configuration

**Database** (`config.json`, or override with the `ARTEX_PG_DSN` environment variable):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM:** `export ANTHROPIC_API_KEY=sk-...` (or `OPENAI_API_KEY`), or enter it on the UI's "LLM settings" page. Optional environment variables: `ARTEX_LLM_PROVIDER` / `ARTEX_LLM_MODEL` / `ARTEX_LLM_BASE_URL` / `ARTEX_LLM_PROXY`. To use a domestic or open model, point `ARTEX_LLM_BASE_URL` at an OpenAI-compatible endpoint.

**Output language:** this edition forces user-facing output into the selected language (English by default) via a small, code-fixed directive appended to each role's system prompt (it does not translate the reasoning body). Switch languages in Settings, or adapt that directive in `agent/prompt.go` (`langDirective`).

**Chinese-first deployment:** build the frontend with `NEXT_PUBLIC_LOCALE=zh` (initial static HTML language) and set `ARTEX_LANG=zh` (server default for agent output and backend messages). The UI, reports, summaries and chat replies start in Chinese, and users can still switch languages in Settings at runtime.

**Concurrency:** the number of worker agents spawned per task is adjustable under "System settings" (default 3).

**Common flags:** `./start.sh -addr :8787 -proxy :8788` — `-addr` is the frontend and API, `-proxy` is the traffic-recording proxy port. `-addr` defaults to `127.0.0.1:8787` (local connections only); pass an explicit bind address such as `:8787` to serve other machines (see "First-run protection" below).

### Model selection and output language

The output-language enforcement is **driven by a prompt directive (`langDirective()` in `agent/prompt.go`), not a hard-coded cap.** So how consistently the output stays in the selected language depends on the model's capability, the role, and the context. The validation figures below were measured with Korean output while Korean was the default; the same trend holds for the other languages.

- **Use a capable frontier model.** In a short validation run that applied only the production directive against a local isolated sandbox, the default model `claude-opus-4-8` kept user-facing output in Korean across all four roles — planner, worker, reporter, and an authorized-sandbox planning request — with no refusals. `gpt-4o` also stayed in Korean on the same scenarios. A cheaper, smaller model (for example `gpt-4o-mini`), by contrast, let the report fall back to the original language. Output-language quality tracks model capability directly, so use a capable model wherever a human reads the report.
- **Some role- and context-dependent drift remains.** Divergence shows up in role and output format more than in language itself. In particular, short outputs such as the worker's final one-sentence summary can expose the model's English chain-of-thought verbatim, and the structured fields of `report_finding` can lean toward English, mirroring the target app and its technical terms. In an earlier run, `gpt-4o`'s planner situation summary also reverted to the original language on some turns. Stating "write in the selected language" explicitly in the task instruction raises the fidelity.
- **Give reasoning models a generous `max_tokens`.** A reasoning model that uses a separate thinking channel can spend a small response-token budget entirely on internal reasoning and leave the user-facing final answer empty. Here the answer itself disappears rather than the language, so set that LLM profile's `max_tokens` high enough.

> **Token-cap pitfall on the OpenAI-compatible path.** OpenAI-family models such as `gpt-4o` cap response tokens at 16,384. OpenAI-compatible requests, however, carry a larger default output cap (32,768), so leaving it unchanged makes every call fail with `400 (max_tokens is too large)`. In that case, **set that profile's `max_tokens` to 16,384 or lower on the LLM settings page.** Anthropic-family models (including the default `claude-opus-4-8`) allow 32,768 and do not hit this pitfall.

### First-run protection (setup token and bind address)

There is a single admin account (`ARTEX`) whose password is created on the first visit at `/setup`. So that whoever reaches a not-yet-initialised instance first cannot claim it, the following protections apply.

- **Setup token.** When the server starts without a password it prints one line `[auth] … Setup token: …` to the console (`docker compose logs artex` under Docker). `/setup` and `POST /api/auth/init` (`setup_token` field) only create the password when that value matches, and wrong attempts are rate-limited. For unattended deployments pin it with `ARTEX_SETUP_TOKEN`, or set the password directly with `ARTEX_ADMIN_PASSWORD` (8+ characters).
- **Binds to 127.0.0.1 by default.** Both the `-addr` default of `artex` and the port publishing in `docker-compose.yml` open the loopback interface only. To reach it from other machines use `-addr :8787` or `ARTEX_BIND=0.0.0.0` in `.env`, but finish the initial setup first and prefer the reverse-proxy layout below. Starting without a password on a non-loopback address logs a warning.
- **Changing the password ends every session.** The token signing key is bound to the password hash, so tokens issued before a change (from the UI, `reset-password.sh`, or a direct DB edit) stop working within seconds. When recovering from a compromised account, also review custom tools, MCP, LLM and notification settings after changing the password.
- **CORS.** `/api` only answers cross-origin browser calls from origins listed in `ARTEX_CORS_ORIGINS` (comma-separated). The embedded UI is same-origin, so this is normally empty; the default only allows `next dev` from `dev.sh` (`http://localhost:5173`).

### Reverse-proxy deployment (HTTPS / expose only 443)

The frontend and the API/SSE are both served by the same backend port (default `:8787`), and the live activity stream connects **same-origin** by default. So there is no need to set `NEXT_PUBLIC_SSE_BASE` separately: expose only 443 to the public network and keep 8787 internal.

SSE holds a long-lived connection and keeps pushing events, so you **must disable buffering** in the reverse proxy. If you don't, the browser connects but receives no events (the activity stream appears stuck loading). An Nginx configuration example is in [`README.zh.md`](README.zh.md#反向代理部署https--只开放-443).

---

## System architecture

ARTEX Ultra is an **autonomous penetration system driven by LLM multi-agents, wrapped in a security layer of its own.** It uses a single Go backend (with the Next.js frontend embedded) over PostgreSQL, and the agent capabilities are provided by the [`norma`](https://github.com/Autumn-27/norma) SDK. At its core is a **dual-graph structure** and the two autonomy mechanisms around it: process-level information exchange between workers, and the planner's multi-round shared todolist.

Alongside the engine sits the security layer: the `guard`/`intercept` tool gate, the traffic-recording proxy that keeps an evidence trail, and the `security/intel` threat-intelligence hub with its `sec_*` tables. The engine decides what to test; the security layer decides what the agent is allowed to do while testing it.

### Overall layers

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (embedded in the single binary via go:embed)"]
    UI["Dashboard · Tasks · Assets · Coverage graph · Traffic · Workspace · System settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/*　JWT auth　SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager　task/engine/store lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals　goal decomposition + scope extraction"]
    PL["planner　the only intent producer"]
    WK["worker　executor ×N"]
    MA["mainagent　human-in-the-loop"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Asset graph　assets / companies / task_scope"]
    EGRAPH["Exploration graph　exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["traffic-recording proxy　MITM + CA recording"]
    GUARD["guard / intercept　tool approval gate"]
    INTEL["security/intel　threat-intel hub + rule registry"]
    ENR["enrich　async DNS / HTTP enrichment"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"records the full Bash / HTTP process"| PROXY
  WK --> GUARD
  API --> INTEL
  INTEL --> DB
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

- **Frontend** — the Next.js static build is embedded into the single binary with `go:embed`. It visualizes tasks, assets, exploration chains, and the coverage graph, and provides the human-in-the-loop chat.
- **server** — handles `net/http` routing, JWT auth, and SSE; the `Manager` owns the lifecycle of tasks, engines, and the DB store.
- **engine** — per task, runs one `plannerLoop` and N worker goroutines, handling intent assignment, timeouts, pause, and drain.
- **agent** — split into goals / planner / worker / mainagent; the `ToolSet` exposes the dual graph as LLM tools.
- **db** — stores the dual graph in PostgreSQL (pgx); the schema embedded via `go:embed` idempotently creates the tables on every startup.
- **support** — the recording MITM proxy, the approval gate, async enrichment, and MCP / skills / memory / report.
- **security layer** — the tool approval gate every call passes through, and the threat-intelligence hub that keeps rules and indicators versioned and quarantined until approved.

### The dual graph: exploration graph + asset graph

The system separates "what the target is" from "how far it has been tested" into two graphs that are independent yet linked by anchors.

- **Asset graph (globally shared)** — the source-of-truth asset store shared across tasks. Nodes are `root_domain / subdomain / ip / service / app / endpoint` and belong to a company. The parent-child relationships (domain → subdomain → service → endpoint) and the dedup keys are all computed by the program; agents submit only the raw information.
- **Exploration graph (independent per task)** — the "thinking and progress" of a single task. Nodes are `goal / intent / fact / finding / hint`, connected by edges such as `spawns / derived_from / yields / proves` to form lineage chains.
- **The two graphs are linked by anchors** — `exploration_anchors(node_id, asset_id)` pins intents, facts, and findings to concrete assets. This lets you query, from the exploration side, which asset a direction was attacking, and conversely which intent tested a given asset in this task and what facts it produced — in both directions.

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per task · progress chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared · source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

> Division of roles: the **planner** reads the state of the exploration graph and judges goals, emitting **intents** to the frontier only when there is a new direction not yet covered. A **worker** takes a **single intent**, executes it with real tools, writes the new assets/facts/findings into both graphs, and then stops. The asset graph is shared truth; the exploration graph is the per-task progress chain.

### The engine and the intent lifecycle (one closed exploration loop)

The engine is an **event-driven** closed loop. When the graph changes it wakes the planner; when the planner emits an intent a worker claims and executes it and writes the results; that write in turn triggers the next round. This cycle continues until a goal is proven (`prove_goal`).

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graph + activity

  EV-->>P: wake
  P->>DB: read state (graph_overview prefetch + coverage/scope)
  P->>FR: assign 0..N intents (with asset_ids)
  Note over P,FR: most wakes assign 0 — if there is no new direction, it ends
  W->>FR: claimNext to receive one intent
  W->>DB: fetch the intent's asset_ids source assets as initial info
  W->>PX: execute real tools (Kali / Bash / HTTP)
  PX-->>W: response (full process recorded + CA verification)
  W->>DB: record fact / asset / finding + step-by-step activity
  DB-->>EV: graph changed
  EV-->>P: wake again (closed loop)
```

### Process-level information exchange between workers

In deep exploration, valuable observations (a particular error, a response fragment, a hidden parameter) often arise during one worker's **execution process** without being recorded as a formal fact. To avoid duplicated effort and let later workers build on earlier observations, workers can **search the processes of other workers.**

- `search_all_worker_traces(q)` — search the execution processes of other workers in the same task by keyword (the worker's own intent steps are excluded automatically). Hits carry an `intent_id`.
- `list_worker_traces` / `get_worker_trace(intent_id, step_ids=[…])` — first see which workers ran, then pull the full content of specific steps of a given worker to exchange details.

This way, even when there is not yet a corresponding fact in the exploration graph, a later worker reuses observations from another's process. Information flows between workers at the "execution process" level while the boundaries stay intact (each worker still performs only its single assigned intent).

```mermaid
flowchart LR
  WA["worker A (intent #12)"] -->|"per-step activity"| ACT[("exploration graph · activity process store")]
  WB["worker B (intent #34)"] -->|"per-step activity"| ACT
  WC["worker C (intent #56)"] ==>|"① search_all_worker_traces(q)"| ACT
  ACT ==>|"② hits in A/B's steps (self excluded)"| WC
  WC ==>|"③ get_worker_trace(intent_id, step_ids)"| ACT
  ACT ==>|"④ return full process content"| WC
```

### The planner's multi-round shared todolist → a stable attack chain

A real attack chain is often an ordered sequence of mutually dependent steps (e.g., find an injection point → obtain credentials → lateral movement → privilege escalation), and dispatching them all in parallel at once would tangle them. So the planner holds a **planning todolist that persists per task and is shared across wakes.**

- The planner is event-driven, so it wakes whenever the graph changes, but **each wake is a fresh session.** The shared todolist records the serial attack chain **once** and then, across subsequent rounds, assigns intents **one step at a time in dependency order** (it does not unfold the whole chain ahead of time in a single round).
- Each round, it assigns an intent only to the next step whose prerequisite is done and whose depended-upon fact already exists, updating the list as it goes (marking fact-satisfied steps complete).

```mermaid
flowchart TB
  subgraph TODO["shared todolist (persists per task · resident across wakes)"]
    direction LR
    T1["1 injection point　[done]"]
    T2["2 obtain credentials　[in progress]"]
    T3["3 lateral movement　[awaiting prereq]"]
    T4["4 privilege escalation　[awaiting prereq]"]
    T1 -. prereq satisfied .-> T2 -.-> T3 -.-> T4
  end
  R1["round 1 wake　dispatch intent ①"] --> T1
  R2["round 2 (① yields fact)　dispatch intent ②"] --> T2
  R3["round 3 (② yields fact)　dispatch intent ③"] --> T3
```

This lets the attack chain progress reliably even in an "event-driven + stateless session" environment — without duplication and without going out of order. This is the core of how ARTEX completes multi-step attack chains autonomously.

---

## Defense and detection material

This repository aims to help the **defending side** understand how autonomous AI attacks work and build the capability to detect and block them. It takes the ARTEX behavior seen in the architecture above and turns it around into a **defender's view**, laying out what to observe and where to tighten.

- **[Defense & Detection Guide (docs/defense-en.md)](docs/defense-en.md)** (also in [Korean](docs/defense-ko.md))
  - How autonomous AI attacks differ from traditional scanners, why they are hard to detect, and how to detect them anyway
  - The fingerprints a defender can observe (IoCs and behavioral signatures) — separated into the target view and the forensic view
  - The entry points attackers target and the corresponding hardening (auxiliary authentication, IDOR, credential stuffing, sessions and secrets)
  - WAF/SIEM/authentication-log detection rules (pseudo-rules), a hardening checklist, and an incident-response summary
  - Korean official channels for indicators of compromise and advisories (KISA, FSI, PIPC) and the reporting duties under Korean law
- **[Deployable detection rules (detections/)](detections/)** — the guide's fingerprint detections shipped as ready-to-use rules: the host/log/SIEM layer as [Sigma](https://sigmahq.io) rules (atomic + correlation; use `sigma convert` for Splunk, Elasticsearch, and others), and the network layer as [Suricata](https://suricata.io) rules targeting the enrich prober and norma SDK WebFetch User-Agents.
  - **[ATT&CK coverage layer (detections/attack/)](detections/attack/)**: a [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layer (JSON) that maps the rules above to the techniques they tag, so you can see at a glance which attack behavior each rule catches. Every technique comes only from a rule's `attack.*` tags, with nothing added by guesswork.
  - **[Machine-readable indicator list (detections/indicators/)](detections/indicators/)**: the unique fingerprints ARTEX itself emits, gathered into a single CSV (`artex_indicators.csv`) and shipped as a ready-to-import MISP event (`artex_indicators.misp.json`) as well, so you can drop them straight into a SIEM lookup table or a threat-intelligence platform (MISP, or anything that ingests the MISP format) as indicators of compromise (IoCs). Every value is a string verified in the repository source, and each row carries its source file and detection rule.
  - **[Host triage script (detections/triage/)](detections/triage/)**: a read-only script, [`artex_host_triage.py`](detections/triage/artex_host_triage.py), for the responder standing at a single suspected host's shell with no SIEM or network sensor. It checks the same fingerprints the rules above do, plus — on the box itself — the three host/DB indicators the indicator CSV deliberately carries without a Sigma rule because they are not log- or network-observable (the server listen port, the recording-proxy endpoint, the PostgreSQL exploration schema). It runs on the standard library alone with nothing to install, and every finding is a triage lead carrying the same caveat as its indicator row, never an attribution on its own.
  - The rules, the layer, the indicators above, and the host-triage script's self-test are all re-run and verified by the repository tests ([detections/tests/](detections/tests/)): a detection rule you cannot run is only a claim.

> This material is continually expanded. Suggest additional detection rules or hardening items as issues, and when you send a rule directly, please follow the contract in [the "Contributing detection rules and detection tests" section of the contributing guide](CONTRIBUTING.en.md#contributing-detection-rules-and-detection-tests) (ground every indicator in observable fact, state the limits, pass static validation, and include a reproducible test).

---

## Development

Local development and testing:

```bash
./dev.sh    # backend (:8787) + traffic proxy (:8788) + frontend next dev (:5173) → http://localhost:5173
```

- Backend: `go run ./cmd/artex` (without `-tags embedui` the frontend is not embedded)
- Frontend: `cd web && npm run dev` (proxies `/api` to the backend, with hot reload)
- Tests: `go test ./...`
- Mock preview (no backend): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

For other development topics (such as manual vulnerability re-verification), see the "开发" (Development) section of [`README.zh.md`](README.zh.md#开发).

The changes this edition adds on top of upstream ARTEX are tracked in the [changelog (CHANGELOG.en.md)](CHANGELOG.en.md); Ultra's own security work is summarised in [What Ultra adds](#what-ultra-adds) and detailed in [`docs/security-evolution/`](docs/security-evolution/).

---

## License and disclaimer

### Open-source license

This project is distributed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. The full terms are in the [LICENSE](LICENSE) file at the repository root.

Anyone is free to use, modify, and distribute it, but **derivative works must also be released under AGPL-3.0.** In particular, if you modify this project and **provide it to users over a network (e.g., as an online service), you must make the corresponding complete source code available to those users.** This global edition likewise keeps AGPL-3.0.

> ⚠️ **Important:** an open-source license itself does not restrict how the software may be used. The "Usage restrictions" and "Disclaimer" below are an additional covenant and a serious notice that the original author requires of users — please observe them.

### Usage restrictions

- Use this tool to **read and study the source code**, and to **verify its technical principles in a locally isolated environment.**
- Unless the target is one you own or for which you have **explicit written authorization**, do not scan, probe, exploit, or attack any website, online service, or connected system.
- Using it for illegal intrusion, data theft, denial of service (DoS), or any other destructive or criminal activity is strictly prohibited.
- You must comply with all laws on network security, data protection, and computer crime in your country and region (in Korea, the 정보통신망법, 개인정보보호법, and others).

### Disclaimer

This project is provided "AS IS" without any warranty, express or implied. The original author and contributors are not liable for any direct or indirect damage, data loss, system damage, or legal dispute arising from the use of this tool (regardless of whether it was used appropriately). **Downloading, installing, or using this project is deemed to constitute your having read, understood, and agreed to all of the above conditions.**

**All legal responsibility and consequences rest with the user.**

---

## Project lineage

- This repository: [markmini1234/ARTEX-Ultra](https://github.com/markmini1234/ARTEX-Ultra)
- English edition it forked from: [jiwoochris/artex-global](https://github.com/jiwoochris/artex-global)
- Original project: [Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX) (upstream repository currently unreachable, checked 2026-10)
- Original README (Chinese): [README.zh.md](README.zh.md)
- Original online demo (Chinese UI): [https://artex-demo.vercel.app/](https://artex-demo.vercel.app/)
- Agent SDK: [Autumn-27/norma](https://github.com/Autumn-27/norma)
- Security-evolution design and audit: [`docs/security-evolution/`](docs/security-evolution/)
- Isolation boundary and what still depends on deployment: [`docs/security-evolution/07-sandbox-and-egress.md`](docs/security-evolution/07-sandbox-and-egress.md)
- Roles and two-person approval: [`docs/security-evolution/08-rbac-and-approval.md`](docs/security-evolution/08-rbac-and-approval.md)
- Target-artifact approval and its limits: [`docs/security-evolution/09-artifact-execution-guard.md`](docs/security-evolution/09-artifact-execution-guard.md)
