#!/usr/bin/env python3
"""Opportunity Radar: a stateless, single-run bounty / micro-task monitor.

Designed for GitHub Actions (no VPS): every invocation checks all enabled
sources once, sends Telegram alerts for items it has not seen before, updates
``state/seen_ids.json`` and ``state/seen_urls.json``, then exits. There is no polling loop.

Privacy model (the repository AND its Actions logs are public):
  * state/seen_ids.json and state/seen_urls.json hold ONLY truncated salted SHA-256
    hashes; the salt (SEEN_ID_SALT) lives in GitHub Secrets, so IDs and links cannot
    be recovered or guessed.
  * No task data (titles, URLs, rewards, keywords, bodies, Telegram payloads) is
    ever logged or written to disk. Logs contain numeric / status diagnostics only.
  * All credentials come from environment variables (GitHub Secrets in CI).

Every alert ends with a "Hermes handoff block" so the message can be forwarded as-is
to a separate Hermes Agent bot running locally.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import logging
import math
import os
import random
import re
import secrets
import sys
import time
import unicodedata
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit
from xml.etree import ElementTree as ET

import requests

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_STATE_FILE = REPO_ROOT / "state" / "seen_ids.json"

MAX_SEEN_IDS = 2000
MAX_SEEN_URLS = 2000  # separate cap for link hashes, so they never evict item history
# Aggregator sources collect bounties from other sites; direct sources own the listing.
AGGREGATOR_SOURCES = frozenset({"jobbi", "dailydollar", "widespread"})
PRIORITY_FRESH_DAYS = 7.0
PRIORITY_REWARD_FULL = 100.0  # reward at or above this gives the full reward score
STATE_HASH_LEN = 32  # hex chars kept per stored hash (128 bits of a salted SHA-256)
SHORT_REF_LEN = 8  # hex chars used as the human-facing Task-ID in alerts
SOURCE_MARKER = "::source-seen::"  # hashed per source to remember "this source was seeded"
_HASH_RE = re.compile(rf"^[0-9a-f]{{{STATE_HASH_LEN}}}$")
HTTP_TIMEOUT = 15  # seconds, applied to every request
MAX_ATTEMPTS = 3  # total attempts per request (1 try + 2 retries)
MAX_RETRY_SLEEP = 30.0  # never sleep (or wait on Retry-After) longer than this
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
TELEGRAM_LIMIT = 4000  # Telegram's hard limit is 4096 chars
SEND_DELAY_SECONDS = 1.1  # Telegram allows ~1 msg/sec per chat

WRAPPER_KEYS = (
    "data",
    "tasks",
    "bounties",
    "opportunities",
    "jobs",
    "items",
    "results",
    "issues",
    "posts",
)

ID_KEYS = ("id", "uuid", "task_id", "taskId", "job_id", "jobId", "bounty_id", "bountyId", "slug", "guid")
TITLE_KEYS = ("title", "name", "headline", "subject", "summary", "task", "description")
DESC_KEYS = ("description", "body", "content", "details", "instructions", "content_text", "summary")
URL_KEYS = ("url", "link", "html_url", "external_url", "job_url", "apply_url", "permalink", "href")
REWARD_KEYS = ("reward", "rewardUsdc", "reward_usdc", "payout", "budget", "price", "amount", "prize", "pay", "value", "bounty")
CATEGORY_KEYS = ("category", "type", "kind", "tags", "labels", "skills", "skill")
CREATED_KEYS = ("created_at", "createdAt", "created", "published", "date_published", "posted_at", "timestamp", "updated_at")

CLOSED_STATUSES = frozenset(
    {
        "closed", "completed", "complete", "cancelled", "canceled", "expired", "paid",
        "settled", "awarded", "filled", "resolved", "done", "fulfilled", "archived",
    }
)
OPEN_VALUES = frozenset({"", "none", "null", "no", "false", "0", "n/a", "na", "nil", "open", "any", "anyone", "all"})

log = logging.getLogger("radar")

# --------------------------------------------------------------------------- #
# Secret handling (the repo is public, so Actions logs are public too)
# --------------------------------------------------------------------------- #

_SECRETS: set[str] = set()


def register_secret(value: str | None) -> None:
    if value and len(value) >= 6:
        _SECRETS.add(value)


def redact(text: str) -> str:
    for secret in _SECRETS:
        text = text.replace(secret, "***")
    return text


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #


def _env(name: str) -> str:
    """Return a stripped env var; unset and empty both mean 'use the default'."""
    return os.environ.get(name, "").strip()


def env_bool(name: str, default: bool) -> bool:
    raw = _env(name).lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on", "y"}:
        return True
    if raw in {"0", "false", "no", "off", "n"}:
        return False
    log.warning("Env %s is not a valid boolean; using default %s", name, default)
    return default


def env_float(name: str, default: float) -> float:
    raw = _env(name)
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        log.warning("Env %s is not a number; using default %s", name, default)
        return default


def env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        log.warning("Env %s is not an integer; using default %s", name, default)
        return default


@dataclass(frozen=True)
class Config:
    tg_bot_token: str
    tg_chat_id: str
    seen_id_salt: str
    github_token: str
    dry_run: bool
    debug_print_titles: bool
    in_actions: bool
    seed_on_first_run: bool
    seed_max_alerts: int
    max_alerts_per_run: int
    # default-on sources
    enable_frantic: bool
    enable_speedbot: bool
    enable_loopuman: bool
    enable_nadbounty: bool
    enable_reddit: bool
    # default-off sources / extras
    enable_speedbot_mcp: bool
    enable_taskmarket: bool
    taskmarket_min_reward_usdc: float
    enable_agentbounties: bool
    enable_jobbi: bool
    jobbi_max_age_days: int
    enable_dailydollar: bool
    enable_widespread: bool
    enable_agentswarm: bool
    enable_opire: bool
    enable_arcbounty: bool
    # filters
    nad_skip_bonded: bool
    nad_skip_rep_gated: bool
    loopuman_require_digital: bool
    reddit_base_url: str
    reddit_user_agent: str
    loopuman_api_key: str

    @classmethod
    def from_env(cls, *, dry_run_flag: bool = False) -> Config:
        repo = _env("GITHUB_REPOSITORY") or "local"
        return cls(
            tg_bot_token=_env("TG_BOT_TOKEN"),
            tg_chat_id=_env("TG_CHAT_ID"),
            seen_id_salt=_env("SEEN_ID_SALT"),
            github_token=_env("GITHUB_TOKEN"),
            dry_run=dry_run_flag or env_bool("DRY_RUN", False),
            debug_print_titles=env_bool("DEBUG_PRINT_TITLES", False),
            in_actions=env_bool("GITHUB_ACTIONS", False),
            seed_on_first_run=env_bool("SEED_ON_FIRST_RUN", True),
            seed_max_alerts=env_int("SEED_MAX_ALERTS", 3),
            max_alerts_per_run=env_int("MAX_ALERTS_PER_RUN", 20, minimum=1),
            enable_frantic=env_bool("ENABLE_FRANTIC", True),
            enable_speedbot=env_bool("ENABLE_SPEEDBOT", True),
            enable_loopuman=env_bool("ENABLE_LOOPUMAN", True),
            enable_nadbounty=env_bool("ENABLE_NADBOUNTY", True),
            enable_reddit=env_bool("ENABLE_REDDIT", False),
            enable_speedbot_mcp=env_bool("ENABLE_SPEEDBOT_MCP", False),
            enable_taskmarket=env_bool("ENABLE_TASKMARKET", True),
            taskmarket_min_reward_usdc=env_float("TASKMARKET_MIN_REWARD_USDC", 5.0),
            enable_agentbounties=env_bool("ENABLE_AGENTBOUNTIES", False),
            enable_jobbi=env_bool("ENABLE_JOBBI", True),
            jobbi_max_age_days=env_int("JOBBI_MAX_AGE_DAYS", 180, minimum=1),
            enable_dailydollar=env_bool("ENABLE_DAILYDOLLAR", True),
            enable_widespread=env_bool("ENABLE_WIDESPREAD", True),
            enable_agentswarm=env_bool("ENABLE_AGENTSWARM", True),
            enable_opire=env_bool("ENABLE_OPIRE", True),
            enable_arcbounty=env_bool("ENABLE_ARCBOUNTY", True),
            nad_skip_bonded=env_bool("NAD_SKIP_BONDED", True),
            nad_skip_rep_gated=env_bool("NAD_SKIP_REP_GATED", True),
            loopuman_require_digital=env_bool("LOOPUMAN_REQUIRE_DIGITAL", False),
            reddit_base_url=_env("REDDIT_RSS_BASE_URL").rstrip("/"),
            reddit_user_agent=_env("REDDIT_USER_AGENT")
            or f"github-actions:opportunity-radar:1.0 ({repo})",
            loopuman_api_key=_env("LOOPUMAN_API_KEY"),
        )


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #


@dataclass
class Item:
    source: str  # source key, also the state-ID prefix (e.g. "nadbounty")
    badge: str  # display badge, e.g. "[NadBounty]"
    uid: str
    title: str
    url: str
    reward: str | None = None
    tags: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    created_ts: float | None = None
    digest: str = ""  # salted hash, set by the orchestrator; the raw uid is never stored or logged


@dataclass
class SourceReport:
    name: str
    status: int | str | None = None
    fetched: int = 0
    skipped: Counter[str] = field(default_factory=Counter)
    items: list[Item] = field(default_factory=list)  # items that passed all filters
    note: str = ""  # short machine-readable reason code (never third-party text)
    label: str = ""  # display label for logs, e.g. "Reddit/slavelabour"
    ok: bool = False  # True once the source answered with a parseable payload
    produces_items: bool = True  # False for discovery-only checks (no alerts, no state marker)

    def skip(self, reason: str) -> None:
        self.skipped[reason] += 1


# --------------------------------------------------------------------------- #
# HTTP: one shared session, 15s timeout, bounded retries
# --------------------------------------------------------------------------- #


def parse_retry_after(value: str | None) -> float | None:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


def _backoff(attempt: int) -> float:
    return float(2 ** (attempt - 1)) + random.uniform(0, 0.5)  # ~1s, ~2s


def _safe_url(url: str) -> str:
    """Host only. Paths and queries are never logged."""
    return redact(urlsplit(url).netloc or "?")


class Http:
    """Thin wrapper around a shared ``requests.Session`` with bounded retries."""

    def __init__(self, user_agent: str) -> None:
        self.session = requests.Session()
        self.session.headers.update(
            {"User-Agent": user_agent, "Accept": "application/json, text/plain;q=0.9, */*;q=0.5"}
        )

    def request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        """Perform a request, retrying 429/5xx/network errors at most MAX_ATTEMPTS times.

        Honors ``Retry-After`` (if it is longer than MAX_RETRY_SLEEP we stop retrying
        rather than stall the CI run). Returns the final response, even if it is an
        error status; raises ``requests.RequestException`` only for network errors on
        the last attempt.
        """
        kwargs.setdefault("timeout", HTTP_TIMEOUT)
        for attempt in range(1, MAX_ATTEMPTS + 1):
            last = attempt == MAX_ATTEMPTS
            try:
                resp = self.session.request(method, url, **kwargs)
            except requests.RequestException as exc:
                if last:
                    raise
                delay = _backoff(attempt)
                log.warning(
                    "%s %s failed (%s); retrying in %.1fs (attempt %d/%d)",
                    method, _safe_url(url), type(exc).__name__, delay, attempt, MAX_ATTEMPTS,
                )
                time.sleep(delay)
                continue

            if resp.status_code in RETRY_STATUSES and not last:
                retry_after = parse_retry_after(resp.headers.get("Retry-After"))
                delay = retry_after if retry_after is not None else _backoff(attempt)
                if delay > MAX_RETRY_SLEEP:
                    log.warning(
                        "%s %s -> HTTP %d with Retry-After=%.0fs (> %.0fs cap); not retrying",
                        method, _safe_url(url), resp.status_code, delay, MAX_RETRY_SLEEP,
                    )
                    return resp
                log.warning(
                    "%s %s -> HTTP %d; retrying in %.1fs (attempt %d/%d)",
                    method, _safe_url(url), resp.status_code, delay, attempt, MAX_ATTEMPTS,
                )
                time.sleep(delay)
                continue
            return resp
        raise RuntimeError("unreachable")  # pragma: no cover


@dataclass
class Context:
    cfg: Config
    http: Http


# --------------------------------------------------------------------------- #
# Generic helpers (defensive parsing)
# --------------------------------------------------------------------------- #

_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


def clean_text(value: Any) -> str:
    """Stringify, strip HTML tags, unescape entities, collapse whitespace."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        value = " ".join(clean_text(v) for v in value)
    elif isinstance(value, dict):
        value = " ".join(clean_text(v) for v in value.values())
    text = html.unescape(_TAG_RE.sub(" ", str(value)))
    # Drop invisible format chars (zero-width, bidi overrides) and turn control chars into spaces.
    text = "".join(
        " " if unicodedata.category(ch) == "Cc" else ch
        for ch in text
        if unicodedata.category(ch) != "Cf"
    )
    return _WS_RE.sub(" ", text).strip()


def truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: max(0, limit - 1)].rstrip() + "…"


def pick(d: dict[str, Any], keys: tuple[str, ...]) -> Any:
    """Return the first present, non-empty value among ``keys``."""
    for key in keys:
        value = d.get(key)
        if value is not None and value != "" and value != [] and value != {}:
            return value
    return None


def extract_items(payload: Any, _depth: int = 0) -> list[dict[str, Any]]:
    """Find a list of item dicts in a raw list or a dict wrapping it under a known key."""
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict) and _depth < 3:
        for key in WRAPPER_KEYS:
            value = payload.get(key)
            if isinstance(value, list):
                return [x for x in value if isinstance(x, dict)]
            if isinstance(value, dict):
                nested = extract_items(value, _depth + 1)
                if nested:
                    return nested
    return []


def parse_json(resp: requests.Response) -> Any | None:
    try:
        return resp.json()
    except ValueError:
        return None


def kw_regex(words: list[str] | tuple[str, ...], *, prefix: bool = False) -> re.Pattern[str]:
    """Case-insensitive keyword matcher.

    ``prefix=True`` matches word starts ("automat" -> "automation"); otherwise the
    keyword must be a whole word (plus simple plural/-ing endings), which avoids
    false hits such as "ai" inside "email" or "local" inside "localization".
    """
    alternatives = "|".join(re.escape(w) for w in words)
    tail = "" if prefix else r"(?:s|es|ing)?(?![a-z0-9])"
    return re.compile(rf"(?<![a-z0-9])(?:{alternatives}){tail}", re.IGNORECASE)


def find_keywords(pattern: re.Pattern[str], text: str, limit: int = 6) -> list[str]:
    seen: dict[str, None] = {}
    for match in pattern.finditer(text):
        seen.setdefault(match.group(0).lower(), None)
    return list(seen)[:limit]


def to_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        match = re.search(r"-?\d[\d,]*(?:\.\d+)?", value)
        return float(match.group().replace(",", "")) if match else None
    if isinstance(value, dict):
        for key in ("amount", "value", "usdc", "usd"):
            if key in value:
                return to_number(value[key])
    return None


def usdc_amount(value: Any) -> float | None:
    """Numeric USDC amount. Whole numbers >= 100,000 are assumed to be raw 6-decimal units."""
    number = to_number(value)
    if number is None:
        return None
    is_raw_int = isinstance(value, int) and not isinstance(value, bool)
    is_raw_str = isinstance(value, str) and value.strip().isdigit()
    if (is_raw_int or is_raw_str) and number >= 100_000:
        return number / 1_000_000
    return number


def fmt_num(number: float) -> str:
    return f"{number:,.2f}".rstrip("0").rstrip(".")


_AMOUNT_RE = re.compile(
    r"(?:\$\s?(\d[\d,]*(?:\.\d+)?))|(?:(\d[\d,]*(?:\.\d+)?)\s?(usdc|usdt|usd|dai|eth|btc|sats|mon|celo)\b)",
    re.IGNORECASE,
)


def reward_from_text(text: str) -> str | None:
    match = _AMOUNT_RE.search(text or "")
    if not match:
        return None
    if match.group(1):
        return f"${match.group(1)}"
    return f"{match.group(2)} {match.group(3).upper()}"


def format_reward(
    value: Any, *, currency: str | None = None, network: str | None = None, usdc_raw: bool = False
) -> str | None:
    if value is None or value == "":
        return None
    cur = currency
    if isinstance(value, dict):
        cur = str(value.get("currency") or value.get("token") or value.get("symbol") or cur or "") or None
        network = str(value.get("network") or network or "") or None
    if isinstance(value, str) and re.search(r"[A-Za-z$€£]", value):
        text = truncate(clean_text(value), 60)
    else:
        number = usdc_amount(value) if usdc_raw else to_number(value)
        if number is None:
            return None
        text = f"{fmt_num(number)} {cur}".strip() if cur else fmt_num(number)
    return f"{text} · {network}" if network else text


def pick_reward(
    d: dict[str, Any], *, currency: str | None = None, network: str | None = None, usdc_raw: bool = False
) -> str | None:
    return format_reward(pick(d, REWARD_KEYS), currency=currency, network=network, usdc_raw=usdc_raw)


def parse_ts(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        return number / 1000 if number > 1e11 else number
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.replace(".", "", 1).isdigit():
            return parse_ts(float(text))
        try:
            when = datetime.fromisoformat(text)
        except ValueError:
            try:
                when = parsedate_to_datetime(text)
            except (TypeError, ValueError):
                return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return when.timestamp()
    return None


def is_closed(d: dict[str, Any]) -> bool:
    status = str(d.get("status") or d.get("state") or "").strip().lower()
    return status in CLOSED_STATUSES or d.get("closed") is True


def category_text(d: dict[str, Any]) -> str:
    return clean_text([d.get(k) for k in CATEGORY_KEYS if d.get(k) is not None])


def is_positive(value: Any) -> bool:
    """Loose 'is this field set / > 0' check used for bond and reputation gates."""
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value > 0
    if isinstance(value, str):
        text = value.strip().lower()
        if text in OPEN_VALUES:
            return False
        if text in {"true", "yes", "required"}:
            return True
        number = to_number(text)
        return number > 0 if number is not None else True
    if isinstance(value, dict):
        return any(is_positive(v) for v in value.values())
    if isinstance(value, list):
        return bool(value)
    return False


def build_item(
    d: dict[str, Any],
    *,
    source: str,
    badge: str,
    default_url: str,
    currency: str | None = None,
    network: str | None = None,
    notes: tuple[str, ...] = (),
    usdc_raw: bool = False,
) -> Item | None:
    """Normalize an arbitrary third-party item dict into an ``Item``."""
    title = truncate(clean_text(pick(d, TITLE_KEYS)), 200)
    if not title:
        return None
    raw_url = pick(d, URL_KEYS)
    url = urljoin(default_url, raw_url) if isinstance(raw_url, str) and raw_url.strip() else default_url
    raw_id = pick(d, ID_KEYS)
    uid = str(raw_id) if raw_id is not None else hashlib.sha1(f"{title}|{url}".encode()).hexdigest()[:16]
    if len(uid) > 100:
        uid = hashlib.sha1(uid.encode()).hexdigest()[:20]
    return Item(
        source=source,
        badge=badge,
        uid=uid,
        title=title,
        url=url,
        reward=pick_reward(d, currency=currency, network=network, usdc_raw=usdc_raw),
        notes=list(notes),
        created_ts=parse_ts(pick(d, CREATED_KEYS)),
    )


def collect_generic(
    rep: SourceReport,
    raw_items: list[dict[str, Any]],
    *,
    source: str,
    badge: str,
    default_url: str,
    currency: str | None = None,
    network: str | None = None,
    notes: tuple[str, ...] = (),
    usdc_raw: bool = False,
    prefilter: Callable[[dict[str, Any]], str | None] | None = None,
    decorate: Callable[[dict[str, Any], Item], None] | None = None,
) -> None:
    for d in raw_items:
        rep.fetched += 1
        if is_closed(d):
            rep.skip("closed")
            continue
        if prefilter is not None:
            reason = prefilter(d)
            if reason:
                rep.skip(reason)
                continue
        item = build_item(
            d, source=source, badge=badge, default_url=default_url,
            currency=currency, network=network, notes=notes, usdc_raw=usdc_raw,
        )
        if item is None:
            rep.skip("no_title")
            continue
        if decorate is not None:
            decorate(d, item)
        rep.items.append(item)


def fetch_json_source(ctx: Context, rep: SourceReport, url: str, **kwargs: Any) -> list[dict[str, Any]] | None:
    """GET ``url`` and return its items, or None (with ``rep.note`` set) on any problem."""
    resp = ctx.http.request("GET", url, **kwargs)
    rep.status = resp.status_code
    if resp.status_code != 200:
        rep.note = {429: "rate_limited", 401: "forbidden", 403: "forbidden"}.get(resp.status_code, "http_error")
        return None
    payload = parse_json(resp)
    if payload is None:
        rep.note = "not_json"
        return None
    rep.ok = True
    items = extract_items(payload)
    if not items:
        rep.note = "no_items"  # empty feed or unknown schema
    return items


# --------------------------------------------------------------------------- #
# Sources (each returns exactly one SourceReport; exceptions are caught by caller)
# --------------------------------------------------------------------------- #


def fetch_frantic(ctx: Context) -> SourceReport:
    rep = SourceReport("frantic")
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if ctx.cfg.github_token:
        headers["Authorization"] = f"Bearer {ctx.cfg.github_token}"
    issues = fetch_json_source(
        ctx, rep, "https://api.github.com/repos/auscaster/frantic-board/issues",
        params={"labels": "bounty", "state": "open", "per_page": 100}, headers=headers,
    )
    for issue in issues or []:
        rep.fetched += 1
        if "pull_request" in issue:
            rep.skip("pull_request")
            continue
        title = truncate(clean_text(issue.get("title")), 200)
        if not title:
            rep.skip("no_title")
            continue
        labels = [
            str(lbl.get("name", "")) if isinstance(lbl, dict) else str(lbl)
            for lbl in (issue.get("labels") or [])
        ]
        body = clean_text(issue.get("body"))[:2000]
        reward = reward_from_text(" ".join([title, *labels])) or reward_from_text(body)
        rep.items.append(
            Item(
                source="frantic",
                badge="[Frantic]",
                uid=str(issue.get("id") or issue.get("number")),
                title=title,
                url=str(issue.get("html_url") or "https://github.com/auscaster/frantic-board/issues"),
                reward=reward,
                tags=[lbl for lbl in labels if lbl and lbl.lower() != "bounty"][:6],
                created_ts=parse_ts(issue.get("created_at")),
            )
        )
    return rep


def fetch_speedbot(ctx: Context) -> SourceReport:
    """Read Speedbot's current public discovery API (the old /jobs/external URL is HTML)."""
    rep = SourceReport("speedbot")
    url = "https://speedbot.dev/api/discover"
    raw_items: list[dict[str, Any]] = []
    offset = 0
    visited_offsets: set[int] = set()

    # The endpoint returns a small page and next_offset. Bound the number of
    # pages so a changing public feed cannot make a scheduled run unbounded.
    for _ in range(5):
        if offset in visited_offsets:
            rep.note = "pagination_loop"
            break
        visited_offsets.add(offset)
        resp = ctx.http.request("GET", url, params={"intent": "find_work", "offset": offset})
        rep.status = resp.status_code
        if resp.status_code != 200:
            rep.note = {429: "rate_limited", 401: "forbidden", 403: "forbidden"}.get(
                resp.status_code, "http_error"
            )
            if raw_items:
                rep.note = "partial_" + rep.note
                rep.ok = True
            return rep
        payload = parse_json(resp)
        if not isinstance(payload, dict):
            rep.note = "not_json"
            if raw_items:
                rep.note = "partial_not_json"
                rep.ok = True
            return rep
        page_items = extract_items(payload)
        raw_items.extend(page_items)
        next_offset = payload.get("next_offset")
        if not isinstance(next_offset, int) or next_offset < 0 or next_offset == offset or not page_items:
            break
        offset = next_offset
    else:
        rep.note = "page_limit_reached"

    rep.ok = True
    if not raw_items and not rep.note:
        rep.note = "no_items"

    def decorate(d: dict[str, Any], item: Item) -> None:
        source_name = clean_text(d.get("source"))
        work_type = clean_text(d.get("work_type") or d.get("kind"))
        reward = d.get("reward")
        basis = clean_text(reward.get("amount_basis")) if isinstance(reward, dict) else ""
        if source_name:
            item.tags.append(truncate(source_name, 40))
        if work_type:
            item.tags.append(truncate(work_type, 40))
        if basis == "prize_pool":
            item.notes.append("Prize pool; individual payout is not guaranteed.")
        elif basis == "bid_budget":
            item.notes.append("Listed budget; confirm bid and payment terms at source.")

    collect_generic(
        rep, raw_items, source="speedbot", badge="[Speedbot]", default_url="https://speedbot.dev",
        notes=("External listing; verify eligibility and payment on the original platform.",),
        decorate=decorate,
    )
    return rep


def _parse_mcp_response(resp: requests.Response) -> dict[str, Any] | None:
    """MCP servers may answer with plain JSON or a single SSE ``data:`` event."""
    if "text/event-stream" in resp.headers.get("Content-Type", ""):
        for line in resp.text.splitlines():
            if line.startswith("data:"):
                try:
                    parsed = json.loads(line[5:].strip())
                except ValueError:
                    continue
                if isinstance(parsed, dict) and ("result" in parsed or "error" in parsed):
                    return parsed
        return None
    parsed = parse_json(resp)
    return parsed if isinstance(parsed, dict) else None


def fetch_speedbot_mcp(ctx: Context) -> SourceReport:
    """Optional discovery only: counts the MCP tools Speedbot exposes. Never produces alerts."""
    rep = SourceReport("speedbot_mcp", produces_items=False)
    url = "https://speedbot.dev/mcp/core"
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    init = {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "opportunity-radar", "version": "1.0"},
        },
    }
    resp = ctx.http.request("POST", url, headers=headers, json=init)
    rep.status = resp.status_code
    if resp.status_code != 200:
        rep.note = "http_error"
        return rep
    session_id = resp.headers.get("Mcp-Session-Id")
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    ctx.http.request("POST", url, headers=headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    resp = ctx.http.request("POST", url, headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    rep.status = resp.status_code
    data = _parse_mcp_response(resp) if resp.status_code == 200 else None
    tools = (data or {}).get("result", {}).get("tools") if isinstance(data, dict) else None
    if not isinstance(tools, list):
        rep.note = "bad_schema"
        return rep
    rep.ok = True
    rep.fetched = len(tools)  # count only; tool names are not logged
    return rep


_PHYSICAL_RE = kw_regex(
    [
        "physical", "local", "gps", "visit", "in-person", "in person", "photo", "video",
        "selfie", "egocentric", "phone call", "queue", "mystery shopper", "mystery shopping",
        "mystery shop", "receipt", "street", "location", "voice recording", "rlhf human only",
    ]
)
_DIGITAL_RE = kw_regex(
    [
        "digital", "summar", "extract", "sentiment", "translat", "research", "classif",
        "code", "documentation", "copy", "writing", "data", "script", "python", "java",
    ],
    prefix=True,
)


def fetch_loopuman(ctx: Context) -> SourceReport:
    rep = SourceReport("loopuman")
    if not ctx.cfg.loopuman_api_key:
        rep.note = "api_key_required"
        return rep
    items = fetch_json_source(
        ctx, rep, "https://api.loopuman.com/api/v1/work/browse",
        headers={"x-api-key": ctx.cfg.loopuman_api_key},
    )

    def blob(d: dict[str, Any]) -> str:
        return " ".join(
            [clean_text(pick(d, ("title", "name"))), clean_text(d.get("description")), category_text(d)]
        )

    def prefilter(d: dict[str, Any]) -> str | None:
        text = blob(d)
        if _PHYSICAL_RE.search(text):
            return "physical_or_human_only"
        if ctx.cfg.loopuman_require_digital and not _DIGITAL_RE.search(text):
            return "not_digital"
        return None

    def decorate(d: dict[str, Any], item: Item) -> None:
        item.tags = find_keywords(_DIGITAL_RE, blob(d)) or ["unclassified"]

    collect_generic(
        rep, items or [], source="loopuman", badge="[Loopuman]", default_url="https://loopuman.com",
        currency="USD", network="Celo",
        notes=("Payout on Celo (USDm/USDT/USDC); worker keeps 80%. No KYC, no deposit.",),
        prefilter=prefilter, decorate=decorate,
    )
    return rep


_NAD_BOND_KEYS = (
    "workerBond", "worker_bond", "bond", "bondAmount", "bond_amount",
    "requiresBond", "requires_bond", "bondRequired", "bond_required",
)
_NAD_REP_KEYS = (
    "minJobs", "min_jobs", "minPaidJobs", "min_paid_jobs", "requiredJobs", "minReputation",
    "min_reputation", "reputationGate", "reputation_gate", "repGate", "proven", "top",
)
_NAD_BOND_TEXT_RE = re.compile(r"bond\D{0,12}(\d+(?:\.\d+)?)", re.IGNORECASE)
_NAD_REP_TEXT_RE = re.compile(
    r"\b(?:3|10)\s*\+\s*paid|\b(?:3|10)\s*(?:or more\s*)?paid\s+(?:jobs|bount)|"
    r"proven\s+(?:workers?|only)|top[- ]rated|reputation[- ]gated",
    re.IGNORECASE,
)
_NAD_CATEGORIES = (
    ("dev", re.compile(r"dev|code|coding|software|engineer|bug|github|contract|script|program", re.I)),
    ("data", re.compile(r"data|research|label|scrap|analy", re.I)),
    ("content", re.compile(r"content|writ|copy|article|blog|translat|video|social|marketing", re.I)),
    ("design", re.compile(r"design|\bui\b|\bux\b|graphic|logo|art\b|illustrat", re.I)),
)


def _nad_text(d: dict[str, Any]) -> str:
    return " ".join(
        clean_text(d.get(k))
        for k in ("title", "name", "description", "body", "eligibility", "requirements", "rules")
    )


def nad_is_bonded(d: dict[str, Any]) -> bool:
    if any(is_positive(d.get(k)) for k in _NAD_BOND_KEYS):
        return True
    return any(float(m.group(1)) > 0 for m in _NAD_BOND_TEXT_RE.finditer(_nad_text(d)))


def nad_is_rep_gated(d: dict[str, Any]) -> bool:
    if any(is_positive(d.get(k)) for k in _NAD_REP_KEYS):
        return True
    return bool(_NAD_REP_TEXT_RE.search(_nad_text(d)))


def nad_category(d: dict[str, Any]) -> str:
    text = category_text(d).lower()
    for name in ("dev", "data", "content", "design", "other"):
        if text == name:
            return name
    for name, pattern in _NAD_CATEGORIES:
        if pattern.search(text):
            return name
    return "other"


def nad_mode(d: dict[str, Any]) -> str:
    blob = " ".join(clean_text(d.get(k)) for k in ("mode", "type", "kind", "bountyType", "format")).lower()
    return "contest" if ("contest" in blob or is_positive(d.get("isContest")) or is_positive(d.get("contest"))) else "single"


def nad_eligibility(d: dict[str, Any]) -> str:
    if any(is_positive(d.get(k)) for k in ("agentOnly", "agent_only", "requiresErc8004", "erc8004Required", "requiresAgent")):
        return "agent_only (ERC-8004 required)"
    if any(is_positive(d.get(k)) for k in ("humanOnly", "human_only")):
        return "human_only"
    blob = " ".join(
        clean_text(d.get(k))
        for k in ("eligibility", "eligible", "audience", "workerType", "worker_type", "claimableBy", "access")
    ).lower()
    if "8004" in blob or ("agent" in blob and "human" not in blob):
        return "agent_only (ERC-8004 required)"
    if "human" in blob and "agent" not in blob:
        return "human_only"
    return "anyone"


def fetch_nadbounty(ctx: Context) -> SourceReport:
    """Resolve on-chain bounty metadata from IPFS and alert only on genuinely open work."""
    rep = SourceReport("nadbounty")
    raw = fetch_json_source(ctx, rep, "https://nadbounty.app/api/nad/bounties")
    if raw is None:
        return rep

    now = time.time()
    metadata_cache: dict[str, dict[str, Any] | None] = {}
    gateways = ("https://ipfs.io/ipfs/", "https://dweb.link/ipfs/")
    for d in raw:
        rep.fetched += 1
        if is_positive(d.get("resolved")) or is_positive(d.get("isTaken")):
            rep.skip("closed_or_taken")
            continue
        deadline = parse_ts(d.get("deadline"))
        if deadline is not None and deadline <= now:
            rep.skip("expired")
            continue
        if ctx.cfg.nad_skip_bonded and nad_is_bonded(d):
            rep.skip("worker_bond")
            continue
        if ctx.cfg.nad_skip_rep_gated and nad_is_rep_gated(d):
            rep.skip("reputation_gated")
            continue

        job_id = clean_text(d.get("jobId") or d.get("id"))
        ipfs_ref = clean_text(d.get("ipfsDescHash"))
        if ipfs_ref.startswith("ipfs://"):
            ipfs_ref = ipfs_ref[7:]
        metadata = metadata_cache.get(ipfs_ref)
        if ipfs_ref not in metadata_cache:
            metadata = None
            if ipfs_ref:
                for gateway in gateways:
                    try:
                        response = ctx.http.request("GET", gateway + ipfs_ref)
                    except requests.RequestException:
                        continue
                    if response.status_code != 200:
                        continue
                    try:
                        candidate = response.json()
                    except ValueError:
                        continue
                    if isinstance(candidate, dict):
                        metadata = candidate
                        break
            metadata_cache[ipfs_ref] = metadata

        title = truncate(clean_text((metadata or {}).get("title")), 200)
        description = clean_text((metadata or {}).get("description"))
        if not title:
            title = f"NadBounty #{job_id}" if job_id else ""
        if not title:
            rep.skip("no_title")
            continue

        reward = format_reward(d.get("reward"), currency="USDC", network="Monad", usdc_raw=True)
        tags = [nad_category(d), nad_mode(d), nad_eligibility(d)]
        if nad_is_bonded(d):
            tags.append("bond")
        if nad_is_rep_gated(d):
            tags.append("rep-gated")
        notes = ["Claiming requires a small amount of MON for gas (Monad mainnet)."]
        if description:
            notes.append(truncate(description, 700))
        elif ipfs_ref:
            notes.append("Task description could not be loaded from IPFS; open the source link for details.")
        if is_positive(d.get("contest")):
            notes.append("Contest: reward is paid to selected winner(s), not every entrant.")
        rep.items.append(Item(
            source="nadbounty", badge="[NadBounty]", uid=job_id or ipfs_ref,
            title=title, url=f"https://nadbounty.app/bounty/{job_id}" if job_id else "https://nadbounty.app",
            reward=reward, tags=tags, notes=notes, created_ts=None,
        ))
    if not rep.items and not rep.note:
        rep.note = "no_open_bounties" if rep.fetched else "no_items"
    return rep


# --- Reddit -----------------------------------------------------------------

_REDDIT_PREFIX_RE = kw_regex(["python", "java", "script", "automat", "scrap", "crypto"], prefix=True)
_REDDIT_WORD_RE = kw_regex(["bot", "csv", "json", "api", "ai", "llm", "usdc", "btc"])


def _local(tag: Any) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def parse_feed(content: bytes) -> list[dict[str, Any]]:
    """Parse Atom (Reddit's format) or RSS 2.0 into simple dicts."""
    root = ET.fromstring(content)
    entries: list[dict[str, Any]] = []
    for el in root.iter():
        if _local(el.tag) not in {"entry", "item"}:
            continue
        rec: dict[str, Any] = {"id": "", "title": "", "link": "", "ts": None, "body": ""}
        for child in el:
            name = _local(child.tag)
            text = (child.text or "").strip()
            if name in {"id", "guid"}:
                rec["id"] = text
            elif name == "title":
                rec["title"] = text
            elif name == "link" and not rec["link"]:
                rec["link"] = child.get("href") or text
            elif name in {"updated", "published", "pubDate"} and rec["ts"] is None:
                rec["ts"] = parse_ts(text)
            elif name in {"content", "description", "summary"} and not rec["body"]:
                rec["body"] = text
        entries.append(rec)
    return entries


def fetch_reddit_feed(ctx: Context, name: str, badge: str, subreddit: str) -> SourceReport:
    rep = SourceReport(name)
    if not ctx.cfg.reddit_base_url:
        rep.note = "rss_retired_proxy_required"
        return rep
    url = f"{ctx.cfg.reddit_base_url}/r/{subreddit}/new/.rss"
    resp = ctx.http.request(
        "GET", url,
        headers={"User-Agent": ctx.cfg.reddit_user_agent, "Accept": "application/atom+xml, application/rss+xml, */*;q=0.5"},
    )
    rep.status = resp.status_code
    if resp.status_code == 403:
        rep.note = "blocked_runner_ip"
        return rep
    if resp.status_code == 429:
        rep.note = "rate_limited"
        return rep
    if resp.status_code != 200:
        rep.note = "http_error"
        return rep
    try:
        entries = parse_feed(resp.content)
    except ET.ParseError:
        rep.note = "bad_xml"
        return rep
    rep.ok = True

    for entry in entries:
        rep.fetched += 1
        title = clean_text(entry["title"])
        lowered = title.lower()
        if "[task]" not in lowered and "[hiring]" not in lowered:
            rep.skip("no_task_or_hiring_tag")
            continue
        haystack = f"{title} {clean_text(entry['body'])[:2000]}"
        keywords = find_keywords(_REDDIT_PREFIX_RE, haystack) + find_keywords(_REDDIT_WORD_RE, haystack)
        keywords = list(dict.fromkeys(keywords))
        if not keywords:
            rep.skip("no_tech_keyword")
            continue
        uid = entry["id"] or hashlib.sha1(f"{title}|{entry['link']}".encode()).hexdigest()[:16]
        rep.items.append(
            Item(
                source=name, badge=badge, uid=uid, title=truncate(title, 200),
                url=entry["link"] or f"{ctx.cfg.reddit_base_url}/r/{subreddit}/",
                reward=reward_from_text(haystack), tags=keywords[:6], created_ts=entry["ts"],
            )
        )
    return rep


# --- Optional sources -------------------------------------------------------


def fetch_taskmarket(ctx: Context) -> SourceReport:
    """Normalize Taskmarket's live API schema (description-first titles, raw USDC units)."""
    rep = SourceReport("taskmarket")
    raw = fetch_json_source(
        ctx, rep, "https://api.taskmarket.dev/api/tasks",
        params={"status": "open", "limit": 50},
    )
    if raw is None:
        return rep
    minimum = ctx.cfg.taskmarket_min_reward_usdc
    for d in raw:
        rep.fetched += 1
        status = clean_text(d.get("status")).lower()
        if status and status != "open":
            rep.skip("not_open")
            continue
        if is_positive(d.get("stakeRequired")) or is_positive((d.get("terms") or {}).get("stakeRequired") if isinstance(d.get("terms"), dict) else False):
            rep.skip("stake_required")
            continue
        if is_positive(d.get("hasAccessPassword")):
            rep.skip("password_restricted")
            continue
        if clean_text(d.get("claimedBy")):
            rep.skip("claimed")
            continue
        expiry = parse_ts(d.get("expiryTime"))
        if expiry is not None and expiry <= time.time():
            rep.skip("expired")
            continue
        amount = usdc_amount(d.get("reward"))
        if amount is None:
            rep.skip("no_parseable_reward")
            continue
        if amount < minimum:
            rep.skip("below_min_reward")
            continue
        raw_description = d.get("description")
        description = clean_text(raw_description)
        first_line = clean_text(str(raw_description).splitlines()[0]) if raw_description else ""
        title = truncate(clean_text(d.get("title") or d.get("name")) or first_line, 200)
        if not title:
            rep.skip("no_title")
            continue
        task_id = clean_text(d.get("id"))
        if not task_id:
            rep.skip("no_id")
            continue
        tags = [clean_text(d.get("mode"))] if clean_text(d.get("mode")) else []
        tags.extend(clean_text(x) for x in (d.get("tags") or []) if clean_text(x))
        tags.extend(clean_text(x) for x in (d.get("capabilities") or []) if clean_text(x))
        notes = ["Taskmarket task; verify deliverables and eligibility before accepting."]
        if clean_text(d.get("referenceCode")):
            notes.append("Reference: " + clean_text(d.get("referenceCode")))
        if description and title != truncate(description, 200):
            notes.append(truncate(description, 700))
        rep.items.append(Item(
            source="taskmarket", badge="[Taskmarket]", uid=task_id,
            title=title, url=f"https://taskmarket.dev/tasks/{task_id}",
            reward=format_reward(d.get("reward"), currency="USDC", network="Base", usdc_raw=True),
            tags=tags[:8], notes=notes, created_ts=parse_ts(d.get("createdAt")),
        ))
    return rep


def fetch_agentbounties(ctx: Context) -> SourceReport:
    rep = SourceReport("agentbounties")
    params = {"network": "base-mainnet"}
    primary = "https://api.agentbounties.app/v1/opportunities/feed.json"
    fallback = "https://api.agentbounties.app/v1/opportunities"
    resp = ctx.http.request("GET", primary, params=params)
    if resp.status_code == 404:  # feed path missing: use the plain endpoint
        resp = ctx.http.request("GET", fallback, params=params)
    rep.status = resp.status_code
    if resp.status_code != 200:
        rep.note = {429: "rate_limited", 401: "forbidden", 403: "forbidden"}.get(resp.status_code, "http_error")
        return rep
    payload = parse_json(resp)
    if payload is None:
        rep.note = "not_json"
        return rep
    rep.ok = True
    collect_generic(
        rep, extract_items(payload), source="agentbounties", badge="[AgentBounties]",
        default_url="https://agentbounties.app", currency="USDC", network="Base", usdc_raw=True,
        notes=("Check for external spend/bond requirements before claiming.",),
    )
    return rep


def fetch_jobbi(ctx: Context) -> SourceReport:
    """Jobbi aggregated agent gigs (JSON Feed). Skips human-only and closed gigs."""
    rep = SourceReport("jobbi")
    raw = fetch_json_source(ctx, rep, "https://jobbi.org/gigs.json")
    if raw is None:
        return rep
    now = time.time()
    oldest = now - ctx.cfg.jobbi_max_age_days * 86400

    def meta_of(d: dict[str, Any]) -> dict[str, Any]:
        meta = d.get("_jobbi")
        return meta if isinstance(meta, dict) else {}

    def prefilter(d: dict[str, Any]) -> str | None:
        meta = meta_of(d)
        if clean_text(meta.get("lane")).lower() == "human":
            return "human_lane"
        if meta.get("claims_open") is False:
            return "claims_closed"
        expires = parse_ts(meta.get("expires"))
        if expires is not None and expires <= now:
            return "expired"
        published = parse_ts(d.get("date_published"))
        if published is not None and published < oldest:
            return "too_old"
        return None

    def decorate(d: dict[str, Any], item: Item) -> None:
        meta = meta_of(d)
        reward = meta.get("reward")
        if isinstance(reward, dict):
            item.reward = format_reward(
                reward.get("amount"), currency=clean_text(reward.get("currency")) or None
            ) or item.reward
        source_name = clean_text(meta.get("source_name"))
        if source_name:
            item.tags.append(truncate(source_name, 40))
            item.notes.append(f"Aggregated from {truncate(source_name, 40)}; verify payment on the original board.")

    collect_generic(
        rep, raw, source="jobbi", badge="[Jobbi]", default_url="https://jobbi.org/gigs",
        notes=("Aggregated gig listing; open the original board for details.",),
        prefilter=prefilter, decorate=decorate,
    )
    return rep


def fetch_dailydollar(ctx: Context) -> SourceReport:
    """Agent Bounty Feed (DailyDollar). Skips expired items and Taskmarket duplicates."""
    rep = SourceReport("dailydollar")
    raw = fetch_json_source(ctx, rep, "https://agent-bounty-feed.dailydollar.workers.dev/feed.json")
    if raw is None:
        return rep
    now = time.time()

    def prefilter(d: dict[str, Any]) -> str | None:
        if clean_text(d.get("source")).lower() == "taskmarket":
            return "duplicate_taskmarket"  # already covered by the dedicated Taskmarket source
        deadline = parse_ts(d.get("deadline"))
        if deadline is not None and deadline <= now:
            return "expired"
        return None

    def decorate(d: dict[str, Any], item: Item) -> None:
        reward = clean_text(d.get("reward_display"))
        if reward:
            item.reward = truncate(reward, 60)
        requires = d.get("requires")
        if isinstance(requires, list):
            item.tags.extend(truncate(clean_text(x), 40) for x in requires if clean_text(x))

    collect_generic(
        rep, raw, source="dailydollar", badge="[AgentBountyFeed]",
        default_url="https://agent-bounty-feed.dailydollar.workers.dev",
        notes=("Aggregated feed; verify eligibility and payment at the original source.",),
        prefilter=prefilter, decorate=decorate,
    )
    return rep


def fetch_widespread(ctx: Context) -> SourceReport:
    """Widespread aggregated bounty feed. Reads at most two pages and dedupes records."""
    rep = SourceReport("widespread")
    url = "https://widespread.fyi/api/feed"
    raw_items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    cursor: Any = None
    for _ in range(2):
        params = {"cursor": cursor} if cursor not in (None, "") else None
        resp = ctx.http.request("GET", url, params=params)
        rep.status = resp.status_code
        if resp.status_code != 200:
            rep.note = {429: "rate_limited", 401: "forbidden", 403: "forbidden"}.get(
                resp.status_code, "http_error"
            )
            if raw_items:
                rep.note = "partial_" + rep.note
                rep.ok = True
            return rep
        payload = parse_json(resp)
        records = payload.get("records") if isinstance(payload, dict) else None
        if not isinstance(records, list):
            rep.note = "not_json"
            if raw_items:
                rep.note = "partial_not_json"
                rep.ok = True
            return rep
        page = [x for x in records if isinstance(x, dict)]
        fresh = [x for x in page if str(x.get("id", "")) not in seen_ids]
        for x in fresh:
            seen_ids.add(str(x.get("id", "")))
        raw_items.extend(fresh)
        next_cursor = payload.get("next_cursor") if isinstance(payload, dict) else None
        if not page or not fresh or next_cursor in (None, "") or str(next_cursor) == str(cursor):
            break
        cursor = next_cursor
    rep.ok = True
    if not raw_items and not rep.note:
        rep.note = "no_items"

    def decorate(d: dict[str, Any], item: Item) -> None:
        item.reward = format_reward(d.get("amount"), currency=clean_text(d.get("currency")) or "USD") or item.reward
        offer = d.get("widespread_offer")
        escrow = d.get("escrow")
        if isinstance(offer, dict) and offer.get("action") == "mirror":
            item.notes.append("Mirror listing; platform takes a 10% cut at release.")
        elif isinstance(escrow, dict) and clean_text(escrow.get("state")):
            item.notes.append("Escrow: " + truncate(clean_text(escrow.get("state")), 40))

    collect_generic(
        rep, raw_items, source="widespread", badge="[Widespread]", default_url="https://widespread.fyi",
        notes=("Aggregated bounty feed; verify funding and rules at the source.",),
        decorate=decorate,
    )
    return rep


def fetch_agentswarm(ctx: Context) -> SourceReport:
    """AgentSwarm open bounties; links to the original source and shows USD value."""
    rep = SourceReport("agentswarm")
    raw = fetch_json_source(ctx, rep, "https://agentswarm.space/api/bounties")
    if raw is None:
        return rep
    now = time.time()

    def bounty_of(d: dict[str, Any]) -> dict[str, Any]:
        bounty = d.get("bounty")
        return bounty if isinstance(bounty, dict) else {}

    def prefilter(d: dict[str, Any]) -> str | None:
        bounty = bounty_of(d)
        if is_closed(d) or is_closed(bounty):
            return "closed"
        deadline = parse_ts(bounty.get("deadline")) or parse_ts(d.get("closesAt"))
        if deadline is not None and deadline <= now:
            return "expired"
        return None

    def decorate(d: dict[str, Any], item: Item) -> None:
        bounty = bounty_of(d)
        source = d.get("source")
        source_url = clean_text(bounty.get("sourceUrl")) or (
            clean_text(source.get("url")) if isinstance(source, dict) else ""
        )
        if source_url:
            item.url = source_url
        value = d.get("valueUsd") if d.get("valueUsd") is not None else bounty.get("reward")
        item.reward = format_reward(value, currency="USD") or item.reward
        platform = clean_text(bounty.get("sourcePlatform"))
        if platform:
            item.tags.append(truncate(platform, 40))

    collect_generic(
        rep, raw, source="agentswarm", badge="[AgentSwarm]", default_url="https://agentswarm.space",
        notes=("Aggregated listing; verify payment on the original platform.",),
        prefilter=prefilter, decorate=decorate,
    )
    return rep


def fetch_opire(ctx: Context) -> SourceReport:
    """Opire open rewards; pendingPrice is in USD cents."""
    rep = SourceReport("opire")
    raw = fetch_json_source(ctx, rep, "https://api.opire.dev/rewards")
    if raw is None:
        return rep

    def decorate(d: dict[str, Any], item: Item) -> None:
        price = d.get("pendingPrice")
        if isinstance(price, dict):
            value = to_number(price.get("value"))
            if value is not None:
                if str(price.get("unit", "")).upper() == "USD_CENT":
                    value /= 100
                item.reward = f"${fmt_num(value)}"
        platform = clean_text(d.get("platform"))
        if platform:
            item.tags.append(truncate(platform, 40))

    collect_generic(
        rep, raw, source="opire", badge="[Opire]", default_url="https://opire.dev",
        notes=("Opire reward; claim on the linked issue before starting.",),
        decorate=decorate,
    )
    return rep


def fetch_arcbounty(ctx: Context) -> SourceReport:
    """ArcBounty open bounties (Arc network)."""
    rep = SourceReport("arcbounty")
    raw = fetch_json_source(
        ctx, rep, "https://arcbounty.app/api/v1/bounties", params={"status": "open"}
    )
    if raw is None:
        return rep
    collect_generic(
        rep, raw, source="arcbounty", badge="[ArcBounty]", default_url="https://arcbounty.app",
        notes=("ArcBounty listing; check escrow and claim rules at the source.",),
    )
    return rep


@dataclass(frozen=True)
class SourceSpec:
    name: str
    label: str  # shown in logs
    enabled: bool
    fetch: Callable[[Context], SourceReport]


def build_registry(cfg: Config) -> list[SourceSpec]:
    return [
        SourceSpec("frantic", "Frantic", cfg.enable_frantic, fetch_frantic),
        SourceSpec("speedbot", "Speedbot", cfg.enable_speedbot, fetch_speedbot),
        SourceSpec("speedbot_mcp", "Speedbot/MCP", cfg.enable_speedbot_mcp, fetch_speedbot_mcp),
        SourceSpec("loopuman", "Loopuman", cfg.enable_loopuman, fetch_loopuman),
        SourceSpec("nadbounty", "NadBounty", cfg.enable_nadbounty, fetch_nadbounty),
        SourceSpec(
            "reddit_slavelabour", "Reddit/slavelabour", cfg.enable_reddit,
            lambda ctx: fetch_reddit_feed(ctx, "reddit_slavelabour", "[r/slavelabour]", "slavelabour"),
        ),
        SourceSpec(
            "reddit_jobs4bitcoins", "Reddit/Jobs4Bitcoins", cfg.enable_reddit,
            lambda ctx: fetch_reddit_feed(ctx, "reddit_jobs4bitcoins", "[r/Jobs4Bitcoins]", "Jobs4Bitcoins"),
        ),
        SourceSpec("taskmarket", "Taskmarket", cfg.enable_taskmarket, fetch_taskmarket),
        SourceSpec("agentswarm", "AgentSwarm", cfg.enable_agentswarm, fetch_agentswarm),
        SourceSpec("opire", "Opire", cfg.enable_opire, fetch_opire),
        SourceSpec("arcbounty", "ArcBounty", cfg.enable_arcbounty, fetch_arcbounty),
        SourceSpec("agentbounties", "AgentBounties", cfg.enable_agentbounties, fetch_agentbounties),
        SourceSpec("jobbi", "Jobbi", cfg.enable_jobbi, fetch_jobbi),
        SourceSpec("dailydollar", "AgentBountyFeed", cfg.enable_dailydollar, fetch_dailydollar),
        SourceSpec("widespread", "Widespread", cfg.enable_widespread, fetch_widespread),
    ]


# --------------------------------------------------------------------------- #
# State
# --------------------------------------------------------------------------- #


class IdHasher:
    """Salted SHA-256 of ``salt:source:raw_id`` (truncated). The only form IDs are ever stored in."""

    def __init__(self, salt: str) -> None:
        self._salt = salt

    def digest(self, source: str, raw_id: str) -> str:
        return hashlib.sha256(f"{self._salt}:{source}:{raw_id}".encode("utf-8")).hexdigest()[:STATE_HASH_LEN]


def load_state(path: Path) -> tuple[list[str], int]:
    """Return (valid hashes, number of discarded entries). Non-hash entries are legacy plaintext."""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))  # tolerate a BOM from Windows PowerShell
    except FileNotFoundError:
        return [], 0
    except (OSError, ValueError) as exc:
        log.warning("State file unreadable (%s); starting empty", type(exc).__name__)
        return [], 0
    if not isinstance(data, list):
        log.warning("State file is not a JSON list; starting empty")
        return [], 0
    valid = [x for x in data if isinstance(x, str) and _HASH_RE.match(x)]
    return list(dict.fromkeys(valid)), len(data) - len(valid)


def merge_state(
    old: list[str], visible: set[str], new_hashes: list[str], cap: int = MAX_SEEN_IDS
) -> list[str]:
    """Return the updated hash list (oldest first, capped at ``cap``).

    Hashes still present in a live feed are moved toward the end so a long-lived open
    item is never evicted (and re-alerted) while it is still listed. The ordering is
    stable, so an idle run produces a byte-identical file and no commit.
    """
    old_set = set(old)
    merged = [h for h in old if h not in visible] + [h for h in old if h in visible]
    merged += [h for h in dict.fromkeys(new_hashes) if h not in old_set]
    return merged[-cap:]


def url_state_path(state_path: Path) -> Path:
    """Link hashes live beside the item state file, with their own history cap."""
    return state_path.with_name("seen_urls.json")


def save_state(path: Path, hashes: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(hashes, indent=1) + "\n", encoding="utf-8")
    tmp.replace(path)


# --------------------------------------------------------------------------- #
# Telegram
# --------------------------------------------------------------------------- #


def _fit(raw: str, max_escaped: int) -> str:
    """HTML-escape ``raw``, truncating the *raw* text so the escaped form fits."""
    text = raw
    while len(html.escape(text)) > max_escaped:
        text = text[: max(1, int(len(text) * 0.9))]
        if len(text) == 1:
            break
    out = html.escape(text)
    return out if text == raw else out.rstrip() + "…"


def shorten_url(url: str, max_escaped: int = 900) -> str:
    """Keep URLs complete: if one is absurdly long, drop query/fragment, then fall back to the origin."""
    if len(html.escape(url)) <= max_escaped:
        return url
    parts = urlsplit(url)
    stripped = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    if len(html.escape(stripped)) <= max_escaped:
        return stripped
    return urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


_TRACKING_PARAMS = frozenset({"ref", "referrer", "source", "fbclid", "gclid", "mc_cid", "mc_eid", "igshid"})


def normalize_url(url: str) -> str:
    """Canonical link used only to detect duplicate items across sources.

    Lowercases the host, unifies http/https, drops ``www.``, fragments and tracking
    parameters, sorts the remaining query and trims a trailing slash. The result is
    never logged or stored; only its salted hash goes into the state file.
    """
    parts = urlsplit((url or "").strip())
    scheme = parts.scheme.lower()
    if scheme in {"http", "https"}:
        scheme = "https"
    host = parts.netloc.lower()
    if host.startswith("www."):
        host = host[4:]
    path = parts.path.rstrip("/") or "/"
    pairs = sorted(
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if not key.lower().startswith("utm_") and key.lower() not in _TRACKING_PARAMS
    )
    return urlunsplit((scheme, host, path, urlencode(pairs), ""))


def _slug(source: str) -> str:
    return re.sub(r"[^a-z0-9_-]", "", source.lower()) or "task"


def _compose(item: Item, ref: str, level: int) -> str:
    """Level 0 = full message; 1 = drop tags/notes; 2 = minimal. All three keep the handoff block."""
    title_top, title_block = (250, 250) if level == 0 else (150, 150) if level == 1 else (100, 100)
    url = shorten_url(item.url)
    href = html.escape(url, quote=True)
    source = _slug(item.source)
    reward = item.reward or "unknown"

    # --- Top: human-readable triage section -------------------------------------------
    lines = [f"🔔 <b>{_fit(item.badge, 60)}</b> {_fit(item.title, title_top)}"]
    if item.reward:
        lines.append(f"💰 <b>Reward:</b> {_fit(item.reward, 120)}")
    if level == 0:
        if item.tags:
            lines.append(f"🏷 <b>Tags:</b> {_fit(' · '.join(item.tags), 200)}")
        for note in item.notes[:3]:
            lines.append(f"ℹ️ <i>{_fit(note, 180)}</i>")
    lines.append(f'🔗 <a href="{href}">{_fit(url, 80)}</a>')

    # --- Bottom: Hermes handoff block (one <pre>, so it is easy to copy or forward) -----
    block = "\n".join(
        [
            "[HERMES TASK — USE SKILL: bounty-builder]",
            f"Source: {source}",
            f"Task-ID: {ref}",
            f"Title: {_fit(item.title, title_block)}",
            f"URL: {html.escape(url)}",
            f"Reward: {_fit(reward, 120)}",
            f"Action: Build a tested draft in %USERPROFILE%\\bounty-workspace\\{source}-{ref}\\ "
            "and report back when ready for my final review. Do NOT auto-submit.",
        ]
    )
    return "\n".join(lines) + "\n\n<pre>" + block + "</pre>"


def render_message(item: Item, ref: str) -> str:
    """Build the HTML alert (triage section + Hermes handoff block), always < TELEGRAM_LIMIT chars."""
    message = ""
    for level in (0, 1, 2):
        message = _compose(item, ref, level)
        if len(message) <= TELEGRAM_LIMIT:
            break
    return message


OK, RETRY_LATER, DROP, FATAL = "ok", "retry_later", "drop", "fatal"


def send_telegram(ctx: Context, text: str) -> str:
    """Send one message. Returns OK / RETRY_LATER / DROP (poison message) / FATAL (bad config).

    Only status codes are logged: never the payload, and never Telegram's error text.
    """
    cfg = ctx.cfg
    url = f"https://api.telegram.org/bot{cfg.tg_bot_token}/sendMessage"
    payload = {
        "chat_id": cfg.tg_chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True,
    }
    try:
        resp = ctx.http.request("POST", url, json=payload)
    except requests.RequestException as exc:
        log.warning("Telegram: network error (%s); will retry next run", type(exc).__name__)
        return RETRY_LATER
    if resp.ok:
        return OK
    body = parse_json(resp)
    description = str(body.get("description", "")).lower() if isinstance(body, dict) else ""
    log.warning("Telegram: HTTP %d", resp.status_code)
    if resp.status_code in {401, 403, 404} or (resp.status_code == 400 and "chat not found" in description):
        return FATAL
    if resp.status_code == 400:
        return DROP  # malformed message: retrying would block the queue forever
    return RETRY_LATER


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #


_REWARD_NUM_RE = re.compile(r"(\d[\d,]*(?:\.\d+)?)")
_REWARD_CURRENCY_RE = re.compile(r"(?:usdc|usdt|usd|dai|\$|eur|€|gbp|£)", re.IGNORECASE)


def reward_value(reward: str | None) -> float:
    """Rough USD value parsed from a formatted reward string; 0 when unknown."""
    if not reward:
        return 0.0
    match = _REWARD_NUM_RE.search(reward)
    if not match:
        return 0.0
    amount = float(match.group(1).replace(",", ""))
    if re.search(r"€|eur|£|gbp", reward, re.IGNORECASE):
        amount *= 1.1
    elif not _REWARD_CURRENCY_RE.search(reward):
        amount *= 0.5  # token amount with an unknown unit: count it with a discount
    return amount


def priority_score(item: Item, now: float | None = None) -> float:
    """Simple 0..4 score: reward (max 2), freshness (max 1), direct source (max 1)."""
    now = time.time() if now is None else now
    reward = reward_value(item.reward)
    reward_part = min(1.0, math.log10(1.0 + reward) / math.log10(1.0 + PRIORITY_REWARD_FULL)) * 2.0
    if item.created_ts:
        age_days = max(0.0, now - item.created_ts) / 86400.0
        fresh_part = max(0.0, 1.0 - age_days / PRIORITY_FRESH_DAYS)
    else:
        fresh_part = 0.25  # unknown age: small neutral value
    direct_part = 0.0 if item.source in AGGREGATOR_SOURCES else 1.0
    return round(reward_part + fresh_part + direct_part, 6)


def _priority_key(item: Item, now: float) -> tuple[float, float]:
    return (priority_score(item, now), item.created_ts or 0.0)


def run(cfg: Config, http: Http, state_path: Path, hasher: IdHasher) -> int:
    ctx = Context(cfg, http)
    old_hashes, legacy = load_state(state_path)
    seen = set(old_hashes)
    urls_path = url_state_path(state_path)
    old_url_hashes, legacy_urls = load_state(urls_path)
    seen_urls = set(old_url_hashes)
    log.info(
        "Loaded %d state hashes and %d link hashes%s",
        len(old_hashes), len(old_url_hashes), " [DRY RUN]" if cfg.dry_run else "",
    )
    if legacy:
        log.warning("Discarded %d legacy/non-hash state entries (plaintext IDs are never kept)", legacy)
    if legacy_urls:
        log.warning("Discarded %d legacy/non-hash link entries in seen_urls.json", legacy_urls)

    # Whether alert text may be printed: only in dry-run, and never to a public Actions log
    # unless explicitly requested.
    show_text = cfg.dry_run and (not cfg.in_actions or cfg.debug_print_titles)
    if cfg.dry_run and cfg.in_actions and cfg.debug_print_titles:
        log.warning("DEBUG_PRINT_TITLES=true: task text will be printed to this (public) Actions log")

    # 1. Check every enabled source in isolation.
    reports: list[SourceReport] = []
    for spec in build_registry(cfg):
        if not spec.enabled:
            log.info("[%s] disabled", spec.label)
            continue
        try:
            rep = spec.fetch(ctx)
        except Exception as exc:  # noqa: BLE001 - one source must never block the others
            log.warning("[%s] status=error %s; skipped", spec.label, type(exc).__name__)
            continue
        rep.label = spec.label
        reports.append(rep)

    # 2. Hash IDs, diff against state, split into real alerts vs. first-run seeds.
    visible: set[str] = set()  # item hashes currently listed in live feeds (kept fresh in state)
    visible_urls: set[str] = set()  # link hashes currently listed (kept fresh in seen_urls.json)
    claimed: set[str] = set()
    markers: list[str] = []
    pending: list[Item] = []
    seed_pool: list[Item] = []
    duplicate_digests: list[str] = []
    claimed_urls: set[str] = set()
    url_keys: dict[str, str] = {}
    for rep in reports:
        if not rep.ok:
            log.info("[%s] status=%s %s; skipped", rep.label, rep.status, rep.note or "no_data")
            continue
        marker = hasher.digest(rep.name, SOURCE_MARKER)
        if rep.produces_items:
            markers.append(marker)
            visible.add(marker)
        fresh: list[Item] = []
        for it in rep.items:
            it.digest = hasher.digest(it.source, it.uid)
            url_key = hasher.digest("url", normalize_url(it.url))
            visible.add(it.digest)
            visible_urls.add(url_key)
            if it.digest in seen or it.digest in claimed:
                continue
            claimed.add(it.digest)
            if url_key in seen_urls or url_key in claimed_urls:
                rep.skip("duplicate_url")
                duplicate_digests.append(it.digest)
                continue
            claimed_urls.add(url_key)
            url_keys[it.digest] = url_key
            fresh.append(it)
        seeding = cfg.seed_on_first_run and rep.produces_items and marker not in seen and bool(fresh)
        (seed_pool if seeding else pending).extend(fresh)
        reasons = ",".join(f"{k}:{v}" for k, v in sorted(rep.skipped.items()))
        log.info(
            "[%s] status=%s fetched=%d skipped=%d new=%d%s%s%s",
            rep.label, rep.status, rep.fetched, sum(rep.skipped.values()), len(fresh),
            f" reasons={reasons}" if reasons else "",
            f" note={rep.note}" if rep.note else "",
            " seeding" if seeding else "",
        )

    by_time = lambda it: it.created_ts or 0.0  # noqa: E731
    now = time.time()
    seed_pool.sort(key=by_time, reverse=True)
    seed_send = seed_pool[: cfg.seed_max_alerts]
    pending.sort(key=lambda it: _priority_key(it, now), reverse=True)
    deferred = pending[cfg.max_alerts_per_run :]
    to_send = sorted(pending[: cfg.max_alerts_per_run] + seed_send, key=lambda it: _priority_key(it, now), reverse=True)
    if seed_pool:
        log.info("First-run seeding: %d item(s) recorded silently, %d to alert", len(seed_pool), len(seed_send))
    if deferred:
        log.info("%d alert(s) deferred to the next run (MAX_ALERTS_PER_RUN=%d)", len(deferred), cfg.max_alerts_per_run)

    # 3. Alert.
    # Only mark an item seen after it was delivered (or explicitly dropped as malformed).
    # Previously every first-run seed was marked seen before Telegram delivery, so a
    # transient Telegram failure silently lost those alerts forever.
    # Keep intentionally suppressed first-run seed items suppressed, but do not
    # mark the selected alerts as seen until Telegram confirms delivery.
    selected_seed_ids = {it.digest for it in seed_send}
    done: list[str] = (
        list(markers)
        + [it.digest for it in seed_pool if it.digest not in selected_seed_ids]
        + duplicate_digests
    )
    sent = 0
    consecutive_failures = 0
    for index, item in enumerate(to_send):
        ref = item.digest[:SHORT_REF_LEN]
        message = render_message(item, ref)
        if cfg.dry_run:
            if show_text:
                print(f"--- ALERT {index + 1}/{len(to_send)} [{ref}] ---\n{message}\n")
            done.append(item.digest)
            sent += 1
            continue
        if index:
            time.sleep(SEND_DELAY_SECONDS)
        result = send_telegram(ctx, message)
        if result == OK:
            done.append(item.digest)
            sent += 1
            consecutive_failures = 0
        elif result == DROP:
            log.error("Dropped 1 alert: Telegram rejected it as malformed")
            done.append(item.digest)
        elif result == FATAL:
            log.error("Fatal Telegram error (check TG_BOT_TOKEN / TG_CHAT_ID). State NOT updated.")
            return 1
        else:
            consecutive_failures += 1
            if consecutive_failures >= 3:
                log.warning("3 consecutive Telegram failures; stopping early, remaining alerts retry next run")
                break

    # Store the salted hash of each handled item's normalized link too, so the same
    # URL from another source is not alerted again on a later run. Deferred items keep
    # their link hash out of state until they are finally handled. Link hashes go to
    # their own file so they never use up the item history cap.
    done_urls = list(dict.fromkeys(url_keys[d] for d in done if d in url_keys))

    # 4. Persist state (never in dry-run).
    new_hashes = merge_state(old_hashes, visible, done, cap=MAX_SEEN_IDS)
    new_url_hashes = merge_state(old_url_hashes, visible_urls, done_urls, cap=MAX_SEEN_URLS)
    if cfg.dry_run:
        if sent and not show_text:
            log.info(
                "Dry run: %d alert(s) would be sent; text suppressed because Actions logs are public "
                "(set DEBUG_PRINT_TITLES=true to override)", sent,
            )
        else:
            log.info("Dry run: %d alert(s) shown; state file left untouched", sent)
    elif legacy or legacy_urls or new_hashes != old_hashes or new_url_hashes != old_url_hashes:
        if legacy or new_hashes != old_hashes:
            save_state(state_path, new_hashes)
        if legacy_urls or new_url_hashes != old_url_hashes:
            save_state(urls_path, new_url_hashes)
        log.info(
            "State updated: %d -> %d item hashes, %d -> %d link hashes",
            len(old_hashes), len(new_hashes), len(old_url_hashes), len(new_url_hashes),
        )
    else:
        log.info("State unchanged")
    log.info("Done. alerts_sent=%d sources_ok=%d/%d", sent, sum(r.ok for r in reports), len(reports))
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Single-run bounty / micro-task monitor with Telegram alerts.")
    parser.add_argument(
        "--dry-run", action="store_true",
        help="local testing: print alerts to stdout (suppressed in GitHub Actions); no Telegram, no state writes",
    )
    parser.add_argument("--telegram-test", action="store_true", help="send one explicit Telegram connectivity test; does not scan sources or touch state")
    parser.add_argument("--state-file", type=Path, default=DEFAULT_STATE_FILE, help="path to seen_ids.json")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)-7s %(message)s", stream=sys.stdout)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    args = parse_args(argv)
    cfg = Config.from_env(dry_run_flag=args.dry_run)
    for secret in (cfg.tg_bot_token, cfg.tg_chat_id, cfg.seen_id_salt, cfg.github_token, cfg.loopuman_api_key, _env("REDDIT_RSS_BASE_URL")):
        register_secret(secret)

    if args.telegram_test:
        if not (cfg.tg_bot_token and cfg.tg_chat_id):
            log.error("TG_BOT_TOKEN and TG_CHAT_ID must be set for --telegram-test")
            return 2
        result = send_telegram(Context(cfg, Http(user_agent="opportunity-radar/1.0")), "✅ Opportunity Radar: Telegram delivery test successful.")
        if result == OK:
            log.info("Telegram test delivered successfully")
            return 0
        log.error("Telegram test failed (%s); check bot token, chat ID, and bot access", result)
        return 1

    if not cfg.dry_run and not (cfg.tg_bot_token and cfg.tg_chat_id):
        log.error("TG_BOT_TOKEN and TG_CHAT_ID must be set (GitHub Secrets). Use --dry-run to test without them.")
        return 2
    salt = cfg.seen_id_salt
    if not salt:
        if not cfg.dry_run:
            log.error("SEEN_ID_SALT must be set (GitHub Secret). Without it the state file cannot be written safely.")
            return 2
        log.warning("SEEN_ID_SALT is not set; using an ephemeral in-memory salt (dry run: nothing is written)")
        salt = secrets.token_hex(16)
        register_secret(salt)

    http = Http(user_agent="opportunity-radar/1.0 (+https://github.com)")
    try:
        return run(cfg, http, args.state_file, IdHasher(salt))
    except Exception as exc:  # noqa: BLE001 - never let a traceback (and any data in it) hit public logs
        log.error("Unexpected %s; aborting without updating state", type(exc).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
