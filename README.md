# Opportunity Radar

A **private, low-footprint** scanner for crypto / developer micro-bounties and freelance tasks. It runs on **GitHub Actions** (no VPS), alerts your **Scanner Bot** on Telegram, and hands selected tasks to **Hermes Agent** on your Windows PC:

```
GitHub Actions ──► Scanner Bot (Telegram) ──► you tap "Forward" ──► Hermes Bot ──► Hermes Agent (your PC)
   monitor.py        alerts + handoff block      manual, 1 tap        bounty-builder skill, local workspace
```

This repo does scanning and alert handoff only. There is no queue file, no build workflow, and no automated PR/submit step.

```
.
├── .github/workflows/monitor.yml
├── hermes/skills/bounty-builder/SKILL.md   # copy to your Windows PC (see Part B)
├── state/seen_ids.json                     # salted item hashes only
├── state/seen_urls.json                    # salted link hashes only
├── monitor.py
├── requirements.txt
└── README.md
```

## Privacy model (the repo **and its Actions logs are public**)

| Where | What is stored / shown |
|---|---|
| Repo files | Only `state/seen_ids.json` (up to 2,000 **truncated salted SHA-256 hashes** of `SEEN_ID_SALT:source:raw_id`) and `state/seen_urls.json` (up to 2,000 salted hashes of normalized links). Each file has its own cap, so link hashes never reduce item history. No titles, URLs, rewards, feeds, or plaintext IDs. |
| Actions artifacts | None are created. |
| Actions logs | Numeric/status diagnostics only, e.g. `[Frantic] status=200 fetched=3 skipped=1 new=1` or `[Reddit/slavelabour] status=403 blocked_runner_ip; skipped`. Never titles, URLs, keywords, bodies, Telegram payloads, or Telegram error text. Exceptions are logged by type only. |
| `--dry-run` | For **local** testing. In GitHub Actions the alert text is suppressed unless you explicitly set `DEBUG_PRINT_TITLES=true`. |
| Secrets | `TG_BOT_TOKEN`, `TG_CHAT_ID`, `SEEN_ID_SALT`, `GITHUB_TOKEN` live only in GitHub Secrets. `LOOPUMAN_API_KEY` is optional and required only if you want Loopuman alerts. |

The salt is what makes the hashes safe. Without it, someone could hash public task IDs and check which ones you have seen. Back it up: if it changes, all hashes become invalid and each source re-seeds (at most 3 alerts per source).

Task text exists only in your private Telegram chats and on your PC.

## Alert format

```
🔔 [NadBounty] Build a Telegram bot            ← triage section
💰 Reward: 25 USDC · Monad
🏷 Tags: dev · single · anyone
ℹ️ Claiming requires a tiny amount of MON for gas (Monad mainnet).
🔗 https://nadbounty.app/...

[HERMES TASK — USE SKILL: bounty-builder]     ← handoff block (one <pre>)
Source: nadbounty
Task-ID: c8403919
Title: Build a Telegram bot
URL: https://nadbounty.app/...
Reward: 25 USDC · Monad
Action: Build a tested draft in %USERPROFILE%\bounty-workspace\nadbounty-c8403919\ and report back when ready for my final review. Do NOT auto-submit.
```

Duplicate alerts across sources are suppressed by normalized link (host, path and query, without `utm_*`/`ref` tracking parameters or fragments). Only a salted hash of the normalized link is stored in `state/seen_urls.json`, never the link itself.

`Task-ID` is the first 8 hex characters of the item's salted hash, so it's stable and filesystem-safe. Messages stay under 4,000 characters; very long fields are trimmed, and the handoff block is always kept.

## Sources

| Source | Default | Notes |
|---|---|---|
| Frantic | on | Open `bounty` issues in `auscaster/frantic-board`. Claim/solve reference: <https://api.gofrantic.com/mcp.json> |
| Speedbot | on | Uses the public JSON discovery endpoint `/api/discover?intent=find_work` (the old `/jobs/external` URL now serves HTML). External entries are labeled with their originating marketplace and prize-pool/bid caveats. Optional MCP discovery with `ENABLE_SPEEDBOT_MCP` (counts tools only, never alerts). |
| Loopuman | on (requires key) | Requires `LOOPUMAN_API_KEY` from the official instant agent registration. Uses `x-api-key` on the work browse endpoint; physical / human-only tasks are filtered. OpenAPI: <https://api.loopuman.com/openapi.json> |
| NadBounty | on | Skips bonded and reputation-gated bounties by default. Claiming needs a little MON for gas. |
| r/slavelabour, r/Jobs4Bitcoins | off | Reddit discontinued RSS support on 13 Nov 2026. Enable only with a working RSS-compatible proxy by setting `REDDIT_RSS_BASE_URL` and `ENABLE_REDDIT=true`; `[TASK]`/`[HIRING]` + technical keyword filters remain. |
| Taskmarket | on | Reads the live public `/api/tasks` feed, extracts the first description line as the title, links to the task detail page, and filters expired, claimed, password/stake-gated and below-minimum tasks. Minimum reward `TASKMARKET_MIN_REWARD_USDC` (default 5.0). |
| AgentBounties.app | **off** | Its API currently returns HTTP 503 “Service Suspended”; leave disabled until the operator restores it. |
| Jobbi | on | Aggregated gigs from Algora, IssueHunt, BountyHub, BountyBook, OpenWork and more. Human-only, closed, expired and old gigs are filtered. `JOBBI_MAX_AGE_DAYS` (default 180) sets the age limit. |
| AgentBountyFeed (DailyDollar) | on | Public JSON feed. Taskmarket items are skipped because the dedicated Taskmarket source already covers them. |
| Widespread | on | Public bounty feed; reads at most two pages. Mirror listings are labeled. |
| AgentSwarm | on | Open bounties; links point to the original source and show the USD value. |
| Opire | on | Open rewards; prices are converted from USD cents. |
| ArcBounty | on | Open bounties on the Arc network. |

---

# Part A: Scanner repo setup

## 1. Telegram Scanner Bot
In Telegram: **@BotFather → `/newbot`**. Keep the token private. Press **Start** in the new bot's chat, then open `https://api.telegram.org/bot<TOKEN>/getUpdates` in a browser to read your numeric `chat.id`. Don't paste that URL anywhere public.

## 2. GitHub Secrets (required)
**Settings → Secrets and variables → Actions → Secrets**

| Secret | Value |
|---|---|
| `TG_BOT_TOKEN` | Scanner Bot token |
| `TG_CHAT_ID` | your chat ID |
| `SEEN_ID_SALT` | long random string (see the PowerShell checklist) |

`GITHUB_TOKEN` is provided automatically. The run **fails fast (exit 2)** if `TG_*` or `SEEN_ID_SALT` is missing, so the state file is never written in an unsafe way.\n\nOptional: register an agent at <https://loopuman.com/developers> and add the returned API key as the GitHub Actions Secret `LOOPUMAN_API_KEY`. Without it, Loopuman is safely skipped as `api_key_required` (no repeated 401s).

## 3. Optional Variables
**Settings → Secrets and variables → Actions → Variables.** All have defaults.

| Variable | Default | Purpose |
|---|---|---|
| `ENABLE_AGENTBOUNTIES`, `ENABLE_SPEEDBOT_MCP` | `false` | Optional sources / extras |
| `ENABLE_JOBBI`, `ENABLE_DAILYDOLLAR`, `ENABLE_WIDESPREAD`, `ENABLE_AGENTSWARM`, `ENABLE_OPIRE`, `ENABLE_ARCBOUNTY` | `true` | Switch the new default sources off |
| `TASKMARKET_MIN_REWARD_USDC` | `5.0` | Min Taskmarket reward |
| `NAD_SKIP_BONDED`, `NAD_SKIP_REP_GATED` | `true` | NadBounty filters |
| `ENABLE_FRANTIC` / `_SPEEDBOT` / `_LOOPUMAN` / `_NADBOUNTY` / `_TASKMARKET` | `true` | Switch default sources off |\n| `ENABLE_REDDIT` | `false` | Reddit RSS was retired; enable only with a compatible proxy |
| `JOBBI_MAX_AGE_DAYS` | `180` | Jobbi gigs published before this age are skipped |
| `LOOPUMAN_REQUIRE_DIGITAL` | `false` | Only alert on digital/AI-keyword Loopuman tasks |
| `SEED_ON_FIRST_RUN`, `SEED_MAX_ALERTS` | `true`, `3` | First-run (and first-time-per-source) flood control |
| `MAX_ALERTS_PER_RUN` | `20` | Extra alerts are deferred, not lost. Pending items are chosen by a simple score: reward (up to 2), freshness over 7 days (up to 1), direct source vs aggregator (+1). |
| `DEBUG_PRINT_TITLES` | `false` | **Leave false.** Allows dry-run text in public logs. |

If a Reddit proxy URL contains a key, store it as a **Secret** named `REDDIT_RSS_BASE_URL`; the workflow checks the secret first.

## 4. Run it
**Actions → Opportunity Monitor → Run workflow**. For a safe Telegram delivery check, tick `telegram_test` (sends exactly one test message; does not scan sources or touch state). For scanner-only diagnostics, tick `dry_run` (no Telegram, no state commit; the log shows counts only). Afterwards it runs at `:03, :18, :33, :48` every hour. State is committed as `chore: update state [skip ci]` only when the hashes changed.

## Local testing

```powershell
py -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:SEEN_ID_SALT = 'local-test-salt'      # optional: without it an ephemeral in-memory salt is used (with a warning)
$env:SEED_ON_FIRST_RUN = 'false'
py monitor.py --dry-run                     # prints alerts locally; no Telegram, no state writes
```

---

# Part B: Windows + Hermes Agent checklist (PowerShell)

### 1. Add `SEEN_ID_SALT` and reset the state file

```powershell
# Generate a 256-bit random salt (shown only once; keep a private backup)
$b = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$salt = ($b | ForEach-Object { $_.ToString('x2') }) -join ''

# Option 1: GitHub CLI (reads the secret from stdin; nothing is echoed)
$salt | gh secret set SEEN_ID_SALT
# Option 2: Set-Clipboard $salt  → paste it into Settings → Secrets → New repository secret → SEEN_ID_SALT

# Clear any old plaintext state, then push
'[]' | Set-Content -Path .\state\seen_ids.json
if (Test-Path .\state\seen_urls.json) { '[]' | Set-Content -Path .\state\seen_urls.json }
git add state/seen_ids.json state/seen_urls.json; git commit -m "chore: reset state"; git push
```

The bot also discards any non-hash entries it finds. Git history keeps older versions of the file; if you pushed plaintext IDs before and that matters, recreate the repo or rewrite its history.

### 2. Create a second, separate bot for Hermes
In Telegram: **@BotFather → `/newbot`** (new name and username). **Never reuse the Scanner Bot token.** Get your numeric Telegram user ID (for example from **@userinfobot**).

### 3. Install the skill

```powershell
$dest = Join-Path $env:LOCALAPPDATA 'hermes\skills\bounty-builder'
New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item .\hermes\skills\bounty-builder\SKILL.md (Join-Path $dest 'SKILL.md') -Force
```

(Native Windows: `%LOCALAPPDATA%\hermes\…`, not `~/.hermes`.)

### 4. Start the Hermes gateway

```powershell
hermes gateway setup     # choose Telegram; paste the HERMES bot token; enter your numeric user ID as allowed user
# the allow-list is stored as TELEGRAM_ALLOWED_USERS; to set it yourself for this session:
$env:TELEGRAM_ALLOWED_USERS = '123456789'
hermes gateway           # keep this window open
```

Only the user IDs in `TELEGRAM_ALLOWED_USERS` should be able to talk to the bot. Check that `bounty-builder` is listed (`/skills` in chat, or `hermes skills list`).

### 5. Make forwarded tasks queue instead of interrupting
In the **Hermes** Telegram chat, send:

```
/busy queue
```

so a task forwarded while Hermes is working waits its turn rather than interrupting it. If your version doesn't recognise the command, set `display.busy_input_mode: queue` in Hermes's `config.yaml`.

Optional: send `/topic` to use Telegram topics so each task gets its own session. This requires Threaded Mode to be enabled for the bot in @BotFather. Check Hermes's Telegram docs for the current steps.

### Daily flow
1. Scanner Bot sends an alert → skim the triage section.
2. **Forward** the whole message to the Hermes Bot.
3. Hermes builds in `%USERPROFILE%\bounty-workspace\<source>-<id>\`, runs tests, writes a README, and replies **Ready for Review / Blocked**.
4. You review the folder and submit manually. Nothing is ever auto-submitted.

---

## Behaviour notes
- **Per-source seeding:** the first time a source is seen (tracked by a hashed marker), its current items are recorded silently and at most 3 newest are sent. Enabling Taskmarket later won't flood you.
- **Isolation & retries:** every source is separate; one shared `requests.Session`; 15 s timeout; max 3 attempts with exponential backoff honoring `Retry-After`.
- **Telegram failures:** bad token/chat → exit 1, state untouched; transient errors retry next run. First-run seed alerts are only marked seen after successful delivery, so failed sends are retried; intentionally suppressed seed items remain suppressed. Malformed messages are dropped and counted. `python monitor.py --telegram-test` sends one explicit connectivity test without scanning or changing state.
- **Reddit & datacenter IPs:** 403/429 are logged as `blocked_runner_ip` / `rate_limited` and skipped without failing the workflow.
- **Scheduled workflows** may be paused by GitHub after ~60 days of repo inactivity; re-enable in the Actions tab if alerts stop.
