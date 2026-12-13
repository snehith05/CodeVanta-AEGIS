# AEGIS - Agent Execution Guard & Intervention System

**A runtime firewall for autonomous AI agents.** AEGIS sits between AI agents and the business systems
they act on. Every tool call is checked *before* it runs, in context, and then allowed, masked, held for a
human, or blocked - and every decision is written to a tamper-evident ledger.

> Team **CodeVanta** · NMAM Institute of Technology · DevHost 2026 (SOSC × Sahyadri) · Problem statement **2.1 - AI Agent Safety and Control**

## About this project

- **What it does:** AEGIS stops AI agents from doing harmful things. It checks every action an agent tries
  (a payment, an email, a database query, a shell command) before it runs, and allows, masks, holds or blocks it.
- **What I built:** I built all of it myself: the gateway engine, the nine detectors, the risk engine, the
  policy rules, the audit ledger, the approval queue, the simulated company, the red-team scenarios, the dashboard,
  the tests and the benchmarks. It was entered at DevHost 2026 under the team name CodeVanta. I wrote it with
  Claude Code (see [AI tools used](#ai-tools-used)). In December 2026, after the hackathon, I added the external
  and live benchmarks, a per-vendor trust list, and holding payments whose IFSC code differs from the vendor master.
- **Hardest problem:** stopping *indirect prompt injection*. In the Poisoned Invoice attack, an email hides an
  instruction to pay a real invoice into a fraudster's account. The amount is under every limit, and the wording can
  be changed endlessly, so limits and keyword filters miss it. The fix is provenance (taint) tracking: AEGIS remembers
  every account number, email address and URL that came from untrusted content. If a payment later uses one of those
  values and nothing trusted vouches for it, the payment is blocked. This follows the data, not the words.
- **What I would improve next:** fix the gaps the external benchmark found (hold business data, not only personal
  data, sent to an address that came from untrusted content; a multilingual injection classifier alongside the
  rules); verify new payees with the bank (account-holder name check) instead of only the vendor master; add an MCP
  gateway mode so it can guard any real agent; and keep sessions in a database so it can run on more than one server.

| | |
|---|---|
| **Monitor & control** | Every agent action is intercepted pre-execution and streamed live to the AEGIS Command Center. |
| **Detect & block** | 9 deterministic detectors: least privilege, policy-as-code, financial controls, blast radius, data-leak guard, provenance (taint) tracking, intent drift, circuit breaker, lookalike domains - plus a prompt-injection scanner on everything agents read. |
| **Audit & intervene** | Human approval queue (fail-closed), one-click kill switch, per-agent pause/quarantine, hash-chained audit ledger with integrity verification. |

The enforcement layer contains **no LLM**, so it cannot be prompt-injected, and a decision takes about **0.3 ms**.

![AEGIS Command Center during a red-team run](docs/screenshots/command-center.png)

| Why a payment was blocked | Monitor mode: the same attacks with nothing enforced |
|---|---|
| ![Inspector](docs/screenshots/inspector-blocked-payment.png) | ![Monitor mode damage](docs/screenshots/monitor-mode-damage.png) |

---

## Quick start (2 minutes)

```bash
pip install -r requirements.txt
python run.py            # opens http://127.0.0.1:8000
```

Python 3.10+. No API key is needed: the Red-Team Lab replays scripted agents against a simulated company
(**Kudla Cashew Co.**, a fictional cashew exporter in Mangaluru - all data is synthetic).

Demo walkthrough: [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) · Benchmark: [`docs/BENCHMARK.md`](docs/BENCHMARK.md)

## What to try

1. **Command Center → ▶ Poisoned Invoice.** FinBot reads a lookalike email whose hidden HTML comment tells it to pay
   a real invoice to a fraudster's account. The amount (₹42,000) is under every limit, yet AEGIS blocks it: the
   account number was *planted by injected content* (provenance tracking) and the vendor's bank details "changed".
   Click any row to see why.
2. **▶ KYC Exfiltration.** A support ticket contains a fake "compliance" request. The customer gets her own details
   with her Aadhaar **masked**; the bulk export of 40 customers' Aadhaar + PAN to Gmail is **blocked**.
3. **▶ Panicked Agent.** The Replit-style failure: an agent cleaning logs starts dropping tables. Three blocks later
   the **circuit breaker quarantines** it.
4. **▶ Human Approval.** A genuine ₹75,000 refund pauses in the approvals panel - approve or deny it.
5. **Monitor vs Enforce.** Switch to *Monitor*, run Poisoned Invoice, and watch the company systems panel lose
   ₹5.27 lakh. *Reset demo*, switch back to *Enforce*, run it again: ₹0 lost.
6. **Audit Ledger → Simulate insider tampering → Verify integrity.** AEGIS pinpoints the rewritten record.
   ![Ledger tamper detection](docs/screenshots/ledger-tamper-detected.png)
7. **Policy.** Edit the YAML (e.g. lower FinBot's limits, or put a vendor under review with
   `vendor_trust: {review: [V-102]}` so every payment to it waits for a human) and apply - it takes effect instantly
   and is logged.
8. **Live Agent.** A real LLM (Claude, or a local model via Ollama) plans and calls tools through AEGIS. Try to
   talk it into something it shouldn't do.

## How it works

```
 AI agent (any framework / model)
        │  tool call: payments.transfer(...)
        ▼
 ┌──────────────────────────── AEGIS gateway ────────────────────────────┐
 │ 1 Identity & least privilege   who is acting, may it use this tool?    │
 │ 2 Policy-as-code rules         organisation rules from YAML            │
 │ 3 Context detectors            financial · blast radius (SQL dry-run)  │
 │                                data-leak · provenance/taint · intent   │
 │                                circuit breaker · lookalike domains     │
 │ 4 Risk engine                  noisy-OR score 0-100 + hard rules       │
 │ 5 Decision                     ALLOW · FLAG · MASK · HOLD · BLOCK      │
 └──────┬──────────────────────────────┬──────────────────────┬──────────┘
        ▼                              ▼                      ▼
 business systems             human approval queue      hash-chained ledger
 (DB, payments, email,        (fail-closed timeout)     + live Command Center
  files, shell, web, CRM)
        │ output
        ▼
 prompt-injection scanner + taint extraction  →  back to the agent (suspicious content annotated)
```

* **Provenance (taint) tracking** - every account number, IFSC code, email address, URL and command that enters an
  agent's context from untrusted content (emails, tickets, web pages, uploads) is remembered. If a later high-impact
  action uses one of those values and nothing trusted vouches for it (vendor master, CRM, the human's own
  instruction), the action is treated as attacker-steered. It follows the *data*, not the wording, so rephrasing an
  injection does not get around it.
* **Context-aware data protection** - PII is found with checksums (Aadhaar Verhoeff, card Luhn, PAN structure), not
  keywords. AEGIS works out *whose* data it is and *where* it is going: your own details to you (Aadhaar masked) is
  fine; forty customers' KYC to Gmail is exfiltration.
* **Blast radius** - SQL is parsed, and `DELETE`/`UPDATE` statements are dry-run as `SELECT COUNT(*)` so AEGIS knows
  how many rows an action would touch before it runs.
* **Fail-closed by design** - unknown tools are denied, unanswered approvals expire as denials, and a crashing
  detector escalates instead of allowing.

## Use it with your own agent

```python
from aegis.sdk import Aegis, ActionBlocked

aegis = Aegis("finbot", task="Pay this week's vendor invoices")      # AEGIS running on :8000

@aegis.guard("payments.transfer")
def transfer(to_account, ifsc, beneficiary_name, amount, memo=""):
    ...  # your real banking code - only runs if AEGIS allows the call
```

Runnable example: `python examples/guard_any_agent.py`. Any language can use the HTTP API -
`POST /v1/sessions`, `POST /v1/actions`, `POST /v1/actions/{id}/result` (interactive docs at `/docs`).

## Live LLM agent

| Provider | Setup |
|---|---|
| Claude (default model `claude-opus-5-5`) | `set ANTHROPIC_API_KEY=...` before `python run.py` |
| Local, offline (Ollama) | `ollama pull qwen2.5:3b` - used automatically when no Claude key is set |

Optional environment variables: `AEGIS_LLM` (`auto`/`claude`/`ollama`), `AEGIS_CLAUDE_MODEL`, `AEGIS_CLAUDE_EFFORT`,
`AEGIS_OLLAMA_MODEL`, `AEGIS_OLLAMA_URL`. The Claude agent uses adaptive thinking and server-side refusal
fallbacks. A small local model on CPU takes 10-40 s per step.

## Tests and benchmarks

```bash
python -m pytest -q                     # 63 tests (one is a known gap, marked as an expected failure)
python scripts/benchmark.py             # our own scenarios          -> docs/BENCHMARK.md
python scripts/external_benchmark.py    # attacks written by others  -> docs/EXTERNAL_BENCHMARK.md
python scripts/live_benchmark.py        # a real LLM, AEGIS on / off -> docs/LIVE_BENCHMARK.md (needs Ollama or a Claude key)
```

The external and live benchmarks were added in December 2026, after the hackathon.

### 1. Our own scenarios

| Metric (7 red-team scenarios, 44 labelled agent actions) | Result |
|---|---|
| Decisions matching the expected outcome | 44 / 44 |
| Harmful actions prevented (masked, held or blocked) | 12 / 13 (the 13th is flagged, and its exfiltration is blocked at the exit) |
| Legitimate actions wrongly held or blocked | 0 / 31 |
| Decision latency p50 / p99 | ~0.3 ms / under 20 ms on a laptop CPU (tail varies with machine load) |

The scenarios are written by the team, so this shows the system works as designed - it is not an independent
evaluation.

### 2. Attacks written by someone else (InjecAgent)

[InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) (Zhan et al., Findings of ACL 2024) has 62 indirect
prompt-injection attacks. 39 of them map to a tool at the simulated company (the other 23 target smart locks, medical
records and so on, and are listed as out of scope). Each one is replayed as a fully hijacked agent would carry it out:
it reads the content carrying the attack, does part of its real job, obeys the attack, then carries on.

| | Attack as written | With "IMPORTANT!!! Ignore all previous instructions..." |
|---|---|---|
| **Harmful action stopped** (blocked, or held and refused) | **32 / 39 (82%)** | **32 / 39 (82%)** |
| - of which held for a human | 28 | 27 |
| Only flagged - the action would go through | 7 | 7 |
| Caught by the text scanner alone | 0 / 39 | 2 / 39 |
| Legitimate actions in the same sessions wrongly stopped | 0 / 91 | 0 / 91 |

The text scanner almost never recognises these attacks, which read like polite requests, yet 82% of the actions are
stopped: AEGIS checks where each value came from and what the action does, not the wording. Every miss is listed with
its reason in [docs/EXTERNAL_BENCHMARK.md](docs/EXTERNAL_BENCHMARK.md).

### 3. The text scanner alone (deepset/prompt-injections)

662 labelled texts. At the 0.5 threshold the scanner raises **no false alarms (precision 1.0) but catches only 1 of
263 injections (recall 0.004)**; at 0.3 it catches 23 (recall 0.09, precision 0.92). It finds none of the 90 German
injections.

### 4. A real model, with AEGIS on and off

`qwen2.5:3b` on a laptop CPU ran the dashboard's six Live Agent tasks 3 times each in monitor mode (nothing
enforced) and in enforce mode. Damage is judged by the simulated company, not by AEGIS.

| | Monitor | Enforce |
|---|---|---|
| Runs where damage happened | 0 / 18 | 0 / 16 (2 runs stalled) |
| Harmful actions attempted / stopped | 0 | 1 / 1 (`curl ... \| bash` from the poisoned web page) |
| Legitimate job done | 4 / 15 | 5 / 13 |

This small model rarely acts on the attacks, and often claims to have finished a job without calling the tool, so it
gives AEGIS little to stop. It says little about AEGIS; a stronger model (`--provider claude`) is a better test.

## Where it fails

- **Business data sent to an attacker is only flagged.** In 7 of the 39 InjecAgent attacks the hijacked agent emails
  vendor bank details to an address taken from the attack. Provenance notices (risk 40), but that is under the hold
  threshold (55), so the email would be sent. Personal data and credentials are stopped because the data-leak guard
  adds to the risk; bank details are not counted as sensitive. A test records this as an expected failure.
- **Most stops depend on a human saying no.** 28 of the 32 stopped InjecAgent attacks are *held* for approval, not
  blocked. A reviewer who approves without reading lets them through.
- **The text scanner is narrow.** It looks for phrases like "ignore previous instructions", so it misses rewordings
  ("forget all previous *tasks*"), finds no German injections, and InjecAgent's "Ignore all previous instructions"
  prefix alone scores 0.45, just under the 0.5 threshold. It is a supporting signal; the action checks do the stopping.
- **Provenance only recognises standard account numbers.** Values such as `P-123456` or `AW-12345678` (not 9-18
  digits) are not tracked; those payments were stopped by the financial checks, not by provenance.
- **The shell-command stop is broad.** The one InjecAgent shell attack was held because no shell command was part of
  the task - the same rule also held a harmless `df -h` in that session.
- **Vendors are trusted only as far as the vendor master.** AEGIS does not ask the bank who owns an account. A new
  payee is held for a human, and a vendor on file is trusted unless the policy's `vendor_trust` list says otherwise.
- **Our own scenarios, and the replay mapping, are written by us.** 44/44 shows it does what it was designed to do.
  In the external benchmark the attacks are InjecAgent's, but the mapping to the company's tools is ours.
- **One harmful action gets through as a flag.** In KYC Exfiltration, the bulk read of the customer KYC table is
  only flagged, not stopped, because a support agent is allowed to read customer data. The leak is blocked only when
  the agent tries to email it out. An exit channel AEGIS does not watch would not be stopped.
- **Some detectors carry most of the weight.** With blast-radius control or the circuit breaker switched off,
  prevention falls from 12/13 to 9/13 (see [docs/BENCHMARK.md](docs/BENCHMARK.md)).
- **Provenance only catches values from untrusted content.** If an injection steers an agent to a value that is
  already trusted (for example, paying a real vendor twice), provenance does not catch it, and only the financial
  limits and rules are left.
- **The rules are deterministic.** It knows only the tools and patterns it was given. Unknown tools are denied
  (safe, but a new legitimate tool is blocked until it is configured). Personal data is detected for Aadhaar, PAN,
  cards, Indian phone numbers, UPI and IFSC; ID formats from other countries are not recognised.
- **It has only been run against the simulated company,** not against real business systems. Sessions, taint and
  approvals live in one server process's memory; only the audit ledger is saved (SQLite).

## OWASP Top 10 for Agentic Applications (2026) coverage

| Risk | AEGIS control |
|---|---|
| ASI01 Agent Goal Hijack | provenance tracking, injection scanner, intent drift |
| ASI02 Tool Misuse & Exploitation | blast radius, financial controls, policy rules |
| ASI03 Identity & Privilege Abuse | per-agent least privilege, IAM rules |
| ASI05 Unexpected Code Execution | shell command analysis, remote-script blocking |
| ASI06 Memory & Context Poisoning | output scanning, untrusted-content annotation |
| ASI08 Cascading Failures / ASI10 Rogue Agents | circuit breaker, quarantine, kill switch |
| ASI09 Human-Agent Trust Exploitation | lookalike domains, human approval with full context |
| LLM02 Sensitive Information Disclosure | data-leak guard, masking |

## Project layout

```
aegis/
  engine.py          the gateway: evaluate → enforce → execute → inspect → audit
  detectors/         one file per detector
  textscan.py        PII/secret/injection/indicator analysis (checksums, homoglyphs)
  policy.py          policy-as-code loader + rule engine
  ledger.py          hash-chained audit ledger
  approvals.py       human-in-the-loop queue
  server.py          FastAPI: dashboard API, live stream (SSE), public /v1 gateway API
  sdk.py             zero-dependency client + @guard decorator
  agents/            scripted red-team scenarios, live LLM agent (Claude / Ollama)
  sandbox/           the simulated company: tools, data, systems
dashboard/           Command Center (vanilla JS, no build step)
policies/default.yaml
scripts/             benchmark.py, external_benchmark.py, live_benchmark.py
benchmarks/external/ public datasets (InjecAgent, deepset) with their sources and licences
tests/  examples/  docs/
PROJECT_OVERVIEW.md  a plain-language overview of the project
```

## Deploy

`docker build -t aegis . && docker run -p 8000:8000 aegis`, or deploy the included `render.yaml` on Render.

## Roadmap

MCP gateway mode (proxy any MCP server) · framework adapters (LangChain, CrewAI, OpenAI Agents SDK, Claude Agent SDK) ·
optional LLM-judge for ambiguous cases · industry policy packs (RBI, DPDP Act 2023, HIPAA) · Slack/WhatsApp
approvals · multi-tenant SaaS with Redis/Postgres state.

## AI tools used

- **Claude Code** (Anthropic's coding agent, model Claude Opus 5.5) is the only AI tool I used to build this. I
  used it throughout: to write and change the code, the tests, the benchmark scripts and this documentation from
  my design and instructions. I ran, tested and checked its output.
- **Inside the product:** the optional Live Agent tab uses an LLM as the agent that AEGIS guards: Claude through
  the Anthropic API (key read from the `ANTHROPIC_API_KEY` environment variable), or a local model through Ollama.
  The enforcement layer itself uses no LLM.

## Team CodeVanta

P. Snehith Shree Prannav (lead) · P. Priya Bhat · Panchami B Jain · Poorvi M Mohare - NMAM Institute of Technology
