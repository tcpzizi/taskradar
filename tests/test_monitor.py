"""Basic tests for monitor.py: ID hashing, source filtering, message shortening, seeding."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

import monitor
from monitor import (
    Item,
    SourceReport,
    SourceSpec,
    Config,
    Context,
    IdHasher,
    _compose,
    _fit,
    build_registry,
    collect_generic,
    is_closed,
    load_state,
    merge_state,
    render_message,
    run,
    shorten_url,
    truncate,
    fetch_jobbi,
    fetch_dailydollar,
    fetch_widespread,
    fetch_agentswarm,
    fetch_opire,
    fetch_arcbounty,
    normalize_url,
    priority_score,
    reward_value,
)


def make_config(**overrides) -> Config:
    values = dict(
        tg_bot_token="",
        tg_chat_id="",
        seen_id_salt="test-salt",
        github_token="",
        dry_run=True,
        debug_print_titles=False,
        in_actions=False,
        seed_on_first_run=True,
        seed_max_alerts=3,
        max_alerts_per_run=20,
        enable_frantic=False,
        enable_speedbot=False,
        enable_loopuman=False,
        enable_nadbounty=False,
        enable_reddit=False,
        enable_speedbot_mcp=False,
        enable_taskmarket=False,
        taskmarket_min_reward_usdc=5.0,
        enable_agentbounties=False,
        enable_jobbi=False,
        jobbi_max_age_days=180,
        enable_dailydollar=False,
        enable_widespread=False,
        enable_agentswarm=False,
        enable_opire=False,
        enable_arcbounty=False,
        nad_skip_bonded=True,
        nad_skip_rep_gated=True,
        loopuman_require_digital=False,
        reddit_base_url="",
        reddit_user_agent="test-agent",
        loopuman_api_key="",
    )
    values.update(overrides)
    return Config(**values)


class FakeResponse:
    def __init__(self, status: int = 200, payload=None, headers=None, text: str = ""):
        self.status_code = status
        self._payload = payload
        self.headers = headers or {}
        self.text = text
        self.ok = 200 <= status < 300

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeHttp:
    def __init__(self, responses=None):
        self.responses = list(responses or [])
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        if not self.responses:
            return FakeResponse(200, {})
        return self.responses.pop(0)


# --------------------------------------------------------------------------- #
# ID hashing
# --------------------------------------------------------------------------- #


def test_digest_matches_salted_sha256_and_is_truncated():
    hasher = IdHasher("pepper")
    digest = hasher.digest("frantic", "123")
    expected = hashlib.sha256(b"pepper:frantic:123").hexdigest()[: monitor.STATE_HASH_LEN]
    assert digest == expected
    assert len(digest) == monitor.STATE_HASH_LEN
    assert monitor._HASH_RE.match(digest)


def test_digest_changes_with_salt_source_and_id():
    base = IdHasher("salt-a").digest("frantic", "1")
    assert base != IdHasher("salt-b").digest("frantic", "1")
    assert base != IdHasher("salt-a").digest("speedbot", "1")
    assert base != IdHasher("salt-a").digest("frantic", "2")


def test_load_state_discards_legacy_and_duplicate_entries(tmp_path: Path):
    path = tmp_path / "seen_ids.json"
    valid = "a" * monitor.STATE_HASH_LEN
    other = "b" * monitor.STATE_HASH_LEN
    path.write_text(
        f'["{valid}", "{valid}", "{other}", "plain-url-id", 42, "{valid}X"]',
        encoding="utf-8",
    )
    hashes, discarded = load_state(path)
    assert hashes == [valid, other]
    assert discarded == 3


def test_load_state_missing_file_is_empty(tmp_path: Path):
    assert load_state(tmp_path / "missing.json") == ([], 0)


def test_merge_state_moves_visible_hashes_to_end_and_caps_size():
    old = [f"{i:0{monitor.STATE_HASH_LEN}x}" for i in range(monitor.MAX_SEEN_IDS + 5)]
    visible = {old[0]}
    new_hashes = ["f" * monitor.STATE_HASH_LEN]
    merged = merge_state(old, visible, new_hashes)
    assert len(merged) == monitor.MAX_SEEN_IDS
    assert old[0] in merged
    assert new_hashes[0] == merged[-1]
    # stable order when nothing is visible or new
    assert merge_state([old[1], old[2]], set(), []) == [old[1], old[2]]
    # explicit cap keeps a separate limit for link hashes
    assert len(merge_state(old, set(), [], cap=10)) == 10


# --------------------------------------------------------------------------- #
# Source filtering
# --------------------------------------------------------------------------- #


def test_build_registry_respects_enabled_flags():
    default_cfg = make_config(
        enable_frantic=True,
        enable_speedbot=True,
        enable_loopuman=True,
        enable_nadbounty=True,
        enable_taskmarket=True,
    )
    enabled = {spec.name for spec in build_registry(default_cfg) if spec.enabled}
    assert enabled == {"frantic", "speedbot", "loopuman", "nadbounty", "taskmarket"}

    cfg = make_config(enable_frantic=True, enable_reddit=True)
    enabled = {spec.name for spec in build_registry(cfg) if spec.enabled}
    assert enabled == {"frantic", "reddit_slavelabour", "reddit_jobs4bitcoins"}


def test_is_closed_checks_status_state_and_flag():
    assert is_closed({"status": "Closed"})
    assert is_closed({"state": "expired"})
    assert is_closed({"closed": True})
    assert not is_closed({"status": "open"})
    assert not is_closed({"closed": False})


def test_collect_generic_skips_closed_prefiltered_and_untitled():
    rep = SourceReport("demo")
    raw = [
        {"id": "1", "title": "Closed task", "status": "closed"},
        {"id": "2", "title": "Filtered task"},
        {"id": "3", "title": "   "},
        {"id": "4", "title": "Good task", "url": "/task/4"},
    ]
    collect_generic(
        rep,
        raw,
        source="demo",
        badge="[Demo]",
        default_url="https://example.com",
        prefilter=lambda d: "blocked" if d.get("id") == "2" else None,
    )
    assert [item.uid for item in rep.items] == ["4"]
    assert rep.items[0].url == "https://example.com/task/4"
    assert rep.fetched == 4
    assert rep.skipped["closed"] == 1
    assert rep.skipped["blocked"] == 1
    assert rep.skipped["no_title"] == 1


def test_taskmarket_filtering_drops_closed_low_reward_and_claimed():
    raw = [
        {"id": "t1", "title": "Open good", "status": "open", "reward": 10_000_000, "description": "Do work"},
        {"id": "t2", "title": "Closed", "status": "closed", "reward": 10_000_000},
        {"id": "t3", "title": "Too low", "status": "open", "reward": 1_000_000},
        {"id": "t4", "title": "Claimed", "status": "open", "reward": 10_000_000, "claimedBy": "someone"},
        {"id": "t5", "title": "Staked", "status": "open", "reward": 10_000_000, "stakeRequired": True},
    ]
    cfg = make_config(enable_taskmarket=True, taskmarket_min_reward_usdc=5.0)
    http = FakeHttp([FakeResponse(200, {"data": raw})])
    rep = monitor.fetch_taskmarket(Context(cfg, http))
    assert rep.ok
    assert [item.uid for item in rep.items] == ["t1"]
    assert rep.items[0].reward == "10 USDC · Base"
    assert rep.skipped["not_open"] == 1
    assert rep.skipped["below_min_reward"] == 1
    assert rep.skipped["claimed"] == 1
    assert rep.skipped["stake_required"] == 1


def test_nadbounty_skips_bonded_and_reputation_gated():
    assert monitor.nad_is_bonded({"workerBond": 5})
    assert monitor.nad_is_bonded({"description": "requires a bond of 0.5 MON"})
    assert not monitor.nad_is_bonded({"description": "no bond needed"})
    assert monitor.nad_is_rep_gated({"minJobs": 3})
    assert monitor.nad_is_rep_gated({"requirements": "proven workers only"})
    assert not monitor.nad_is_rep_gated({"requirements": "open to everyone"})


def test_loopuman_requires_api_key():
    cfg = make_config(enable_loopuman=True, loopuman_api_key="")
    rep = monitor.fetch_loopuman(Context(cfg, FakeHttp()))
    assert rep.note == "api_key_required"
    assert not rep.ok


# --------------------------------------------------------------------------- #
# Message shortening
# --------------------------------------------------------------------------- #


def test_truncate_keeps_short_text_and_appends_ellipsis():
    assert truncate("short", 10) == "short"
    assert truncate("abcdefghij", 5) == "abcd…"
    assert len(truncate("x" * 500, 200)) == 200


def test_fit_counts_html_escaped_length():
    raw = "<&>" * 50
    fitted = _fit(raw, 60)
    assert len(fitted.rstrip("…")) <= 60
    assert fitted.endswith("…")


def test_shorten_url_drops_query_then_falls_back_to_origin():
    url = "https://example.com/path/to/task?token=abc&ref=long"
    assert shorten_url(url, max_escaped=1000) == url
    stripped = shorten_url(url, max_escaped=40)
    assert stripped == "https://example.com/path/to/task"
    origin = shorten_url(url, max_escaped=25)
    assert origin == "https://example.com/"


def test_render_message_stays_under_telegram_limit_and_keeps_handoff():
    item = Item(
        source="demo",
        badge="[Demo]",
        uid="1",
        title="T" * 5000,
        url="https://example.com/" + "u" * 5000,
        reward="10 USDC",
        tags=["tag"],
        notes=["note " * 500],
    )
    message = render_message(item, "deadbeef")
    assert len(message) <= monitor.TELEGRAM_LIMIT
    assert "HERMES TASK" in message
    assert "deadbeef" in message
    assert message.count("<pre>") == 1 and message.count("</pre>") == 1


def test_compose_escapes_html_and_reduces_levels():
    item = Item(
        source="demo source!",
        badge="[Demo]",
        uid="1",
        title="A & B <script>",
        url="https://example.com/?a=1&b=2",
        reward="5 USDC",
        tags=["x"],
        notes=["a note"],
    )
    full = _compose(item, "12345678", 0)
    assert "&amp; B &lt;script&gt;" in full
    assert "https://example.com/?a=1&amp;b=2" in full
    assert "a note" in full
    minimal = _compose(item, "12345678", 2)
    assert "a note" not in minimal
    assert "Source: demosource" in minimal
    assert "HERMES TASK" in minimal


# --------------------------------------------------------------------------- #
# Seed logic
# --------------------------------------------------------------------------- #


def _seed_item(idx: int, source: str = "demo") -> Item:
    return Item(
        source=source,
        badge="[Demo]",
        uid=str(idx),
        title=f"Task {idx}",
        url=f"https://example.com/{idx}",
        created_ts=float(idx),
    )


def _fake_registry(items):
    def fetch(ctx):
        rep = SourceReport("demo")
        rep.ok = True
        rep.fetched = len(items)
        rep.items = list(items)
        return rep

    return [SourceSpec("demo", "Demo", True, fetch)]


def test_first_run_seeds_silently_and_only_alerts_newest(monkeypatch, tmp_path: Path, capsys):
    items = [_seed_item(i) for i in range(1, 6)]
    monkeypatch.setattr(monitor, "build_registry", lambda cfg: _fake_registry(items))
    cfg = make_config(dry_run=True, seed_on_first_run=True, seed_max_alerts=2)
    state_path = tmp_path / "seen_ids.json"
    hasher = IdHasher("salt")

    assert run(cfg, FakeHttp(), state_path, hasher) == 0
    assert not state_path.exists()  # dry-run never writes state

    # Only the 2 newest items are alerted (dry-run prints them); the rest stay silent.
    out = capsys.readouterr().out
    assert out.count("--- ALERT ") == 2
    assert "Task 5" in out and "Task 4" in out
    assert "Task 1" not in out


def test_seeding_marks_marker_and_suppressed_items_seen(monkeypatch, tmp_path: Path):
    items = [_seed_item(i) for i in range(1, 6)]
    monkeypatch.setattr(monitor, "build_registry", lambda cfg: _fake_registry(items))
    cfg = make_config(
        dry_run=False,
        tg_bot_token="token",
        tg_chat_id="chat",
        seed_on_first_run=True,
        seed_max_alerts=2,
    )
    state_path = tmp_path / "seen_ids.json"
    hasher = IdHasher("salt")
    http = FakeHttp([FakeResponse(200, {"ok": True}) for _ in range(2)])
    monkeypatch.setattr(monitor.time, "sleep", lambda _: None)

    assert run(cfg, http, state_path, hasher) == 0
    stored = monitor.load_state(state_path)[0]
    marker = hasher.digest("demo", monitor.SOURCE_MARKER)
    digests = {hasher.digest("demo", str(i)) for i in range(1, 6)}
    assert marker in stored
    assert digests.issubset(set(stored))  # seeded silently + delivered seeds
    assert len([c for c in http.calls if "sendMessage" in c[1]]) == 2


def test_failed_seed_alert_is_not_marked_seen(monkeypatch, tmp_path: Path):
    items = [_seed_item(1)]
    monkeypatch.setattr(monitor, "build_registry", lambda cfg: _fake_registry(items))
    cfg = make_config(
        dry_run=False,
        tg_bot_token="token",
        tg_chat_id="chat",
        seed_on_first_run=True,
        seed_max_alerts=1,
    )
    state_path = tmp_path / "seen_ids.json"
    hasher = IdHasher("salt")
    http = FakeHttp([FakeResponse(500, {"ok": False}) for _ in range(3)])

    assert run(cfg, http, state_path, hasher) == 0
    stored = set(monitor.load_state(state_path)[0])
    marker = hasher.digest("demo", monitor.SOURCE_MARKER)
    item_digest = hasher.digest("demo", "1")
    assert marker in stored
    assert item_digest not in stored  # retry next run


def test_second_run_alerts_new_items_without_seeding(monkeypatch, tmp_path: Path):
    items = [_seed_item(1)]
    monkeypatch.setattr(monitor, "build_registry", lambda cfg: _fake_registry(items))
    cfg = make_config(
        dry_run=False,
        tg_bot_token="token",
        tg_chat_id="chat",
        seed_on_first_run=False,
    )
    state_path = tmp_path / "seen_ids.json"
    hasher = IdHasher("salt")
    http = FakeHttp([FakeResponse(200, {"ok": True})])
    monkeypatch.setattr(monitor.time, "sleep", lambda _: None)

    assert run(cfg, http, state_path, hasher) == 0
    stored = set(monitor.load_state(state_path)[0])
    assert hasher.digest("demo", "1") in stored
    assert hasher.digest("demo", monitor.SOURCE_MARKER) in stored


def test_max_alerts_per_run_defers_extra_items(monkeypatch, tmp_path: Path):
    items = [_seed_item(i) for i in range(1, 5)]
    monkeypatch.setattr(monitor, "build_registry", lambda cfg: _fake_registry(items))
    cfg = make_config(
        dry_run=False,
        tg_bot_token="token",
        tg_chat_id="chat",
        seed_on_first_run=False,
        max_alerts_per_run=2,
    )
    state_path = tmp_path / "seen_ids.json"
    hasher = IdHasher("salt")
    http = FakeHttp([FakeResponse(200, {"ok": True}) for _ in range(2)])
    monkeypatch.setattr(monitor.time, "sleep", lambda _: None)

    assert run(cfg, http, state_path, hasher) == 0
    stored = set(monitor.load_state(state_path)[0])
    sent_digests = {
        hasher.digest("demo", str(i)) for i in range(3, 5)
    }  # equal score: newest two win the tie
    assert sent_digests.issubset(stored)
    deferred = {hasher.digest("demo", str(i)) for i in range(1, 3)}
    assert deferred.isdisjoint(stored)


# --------------------------------------------------------------------------- #
# New sources: jobbi, dailydollar, widespread, agentswarm, opire, arcbounty
# --------------------------------------------------------------------------- #


def test_jobbi_filters_human_closed_expired_and_formats_reward():
    payload = {
        "items": [
            {
                "id": "algora:o/r#1",
                "title": "Fix bug",
                "url": "https://github.com/o/r/issues/1",
                "_jobbi": {
                    "lane": "agent",
                    "claims_open": True,
                    "source_name": "Algora",
                    "reward": {"amount": 50, "currency": "USD"},
                },
            },
            {"id": "h", "title": "Human job", "url": "https://x.test/h", "_jobbi": {"lane": "human"}},
            {"id": "c", "title": "Closed", "url": "https://x.test/c", "_jobbi": {"claims_open": False}},
            {"id": "e", "title": "Expired", "url": "https://x.test/e", "_jobbi": {"expires": "2000-01-01T00:00:00Z"}},
        ]
    }
    ctx = Context(make_config(), FakeHttp([FakeResponse(200, payload)]))
    rep = fetch_jobbi(ctx)
    assert rep.ok and rep.fetched == 4
    assert len(rep.items) == 1
    item = rep.items[0]
    assert item.uid == "algora:o/r#1"
    assert item.reward == "50 USD"
    assert "Algora" in item.tags
    assert any("Algora" in note for note in item.notes)
    assert rep.skipped == {"human_lane": 1, "claims_closed": 1, "expired": 1}


def test_dailydollar_skips_taskmarket_duplicates_and_expired():
    payload = {
        "items": [
            {
                "source": "makefun",
                "id": "makefun:1",
                "title": "Bounty",
                "url": "https://make.fun/bounty/1",
                "reward": 250,
                "reward_display": "250 USDC pool",
                "deadline": "2999-01-01T00:00:00Z",
                "requires": ["agent_account"],
            },
            {"source": "taskmarket", "id": "taskmarket:1", "title": "Dup", "url": "https://x.test/1"},
            {"source": "emaa", "id": "emaa:1", "title": "Old", "url": "https://x.test/2", "deadline": "2000-01-01T00:00:00Z"},
        ]
    }
    ctx = Context(make_config(), FakeHttp([FakeResponse(200, payload)]))
    rep = fetch_dailydollar(ctx)
    assert rep.ok and len(rep.items) == 1
    assert rep.items[0].reward == "250 USDC pool"
    assert "agent_account" in rep.items[0].tags
    assert rep.skipped == {"duplicate_taskmarket": 1, "expired": 1}


def test_widespread_reads_two_pages_and_stops_on_repeat():
    page1 = {
        "records": [
            {
                "id": "rec-1",
                "title": "Task one",
                "url": "https://x.test/1",
                "amount": "150",
                "currency": "USD",
                "escrow": {"state": "external"},
            }
        ],
        "next_cursor": "1",
    }
    page2 = {"records": [{"id": "rec-1", "title": "Task one dup", "url": "https://x.test/1"}], "next_cursor": "2"}
    ctx = Context(make_config(), FakeHttp([FakeResponse(200, page1), FakeResponse(200, page2)]))
    rep = fetch_widespread(ctx)
    assert rep.ok and len(rep.items) == 1
    assert len(ctx.http.calls) == 2
    assert ctx.http.calls[1][2]["params"] == {"cursor": "1"}
    assert rep.items[0].reward == "150 USD"


def test_agentswarm_links_source_and_skips_closed():
    payload = {
        "bounties": [
            {
                "id": "task-1",
                "title": "Build bot",
                "status": "open",
                "valueUsd": 120,
                "bounty": {"sourceUrl": "https://github.com/o/r/issues/5", "sourcePlatform": "GitHub"},
            },
            {"id": "task-2", "title": "Done", "status": "closed", "bounty": {}},
        ]
    }
    ctx = Context(make_config(), FakeHttp([FakeResponse(200, payload)]))
    rep = fetch_agentswarm(ctx)
    assert rep.ok and len(rep.items) == 1
    item = rep.items[0]
    assert item.url == "https://github.com/o/r/issues/5"
    assert item.reward == "120 USD"
    assert "GitHub" in item.tags
    assert rep.skipped == {"closed": 1}


def test_opire_converts_usd_cents():
    payload = [
        {
            "id": "r1",
            "title": "Fix issue",
            "url": "https://github.com/o/r/issues/1",
            "platform": "GitHub",
            "pendingPrice": {"value": 4200, "unit": "USD_CENT"},
        }
    ]
    ctx = Context(make_config(), FakeHttp([FakeResponse(200, payload)]))
    rep = fetch_opire(ctx)
    assert rep.ok and len(rep.items) == 1
    assert rep.items[0].reward == "$42"
    assert "GitHub" in rep.items[0].tags


def test_arcbounty_handles_empty_open_list():
    payload = {"count": 0, "bounties": []}
    ctx = Context(make_config(), FakeHttp([FakeResponse(200, payload)]))
    rep = fetch_arcbounty(ctx)
    assert rep.ok and rep.items == []
    assert rep.note == "no_items"


# --------------------------------------------------------------------------- #
# Cross-source URL dedupe + Jobbi age filter
# --------------------------------------------------------------------------- #


def test_normalize_url_canonicalizes_host_scheme_slash_and_tracking():
    a = normalize_url("http://www.Example.com/task/1/?utm_source=x&ref=abc&b=2&a=1#frag")
    b = normalize_url("https://example.com/task/1?a=1&b=2")
    assert a == b == "https://example.com/task/1?a=1&b=2"
    assert normalize_url("https://example.com") == "https://example.com/"
    assert normalize_url("https://example.com/Task/?ref=abc&utm_medium=mail") == "https://example.com/Task"


def test_jobbi_skips_very_old_items():
    payload = {
        "items": [
            {
                "id": "new",
                "title": "Fresh gig",
                "url": "https://x.test/new",
                "date_published": "2999-01-01T00:00:00Z",
                "_jobbi": {"lane": "agent", "claims_open": True},
            },
            {
                "id": "old",
                "title": "Ancient gig",
                "url": "https://x.test/old",
                "date_published": "2000-01-01T00:00:00Z",
                "_jobbi": {"lane": "agent", "claims_open": True},
            },
        ]
    }
    ctx = Context(make_config(jobbi_max_age_days=30), FakeHttp([FakeResponse(200, payload)]))
    rep = fetch_jobbi(ctx)
    assert [item.uid for item in rep.items] == ["new"]
    assert rep.skipped["too_old"] == 1


def _two_source_registry(items_a, items_b):
    def make(name, items):
        def fetch(ctx):
            rep = SourceReport(name)
            rep.ok = True
            rep.fetched = len(items)
            rep.items = list(items)
            return rep

        return fetch

    return [
        SourceSpec("alpha", "Alpha", True, make("alpha", items_a)),
        SourceSpec("beta", "Beta", True, make("beta", items_b)),
    ]


def test_run_alerts_once_for_same_url_across_sources(monkeypatch, tmp_path: Path):
    a = [Item(source="alpha", badge="[A]", uid="1", title="Same task", url="https://example.com/task/1?utm_source=alpha")]
    b = [Item(source="beta", badge="[B]", uid="2", title="Same task again", url="http://www.example.com/task/1/")]
    monkeypatch.setattr(monitor, "build_registry", lambda cfg: _two_source_registry(a, b))
    cfg = make_config(dry_run=False, tg_bot_token="token", tg_chat_id="chat", seed_on_first_run=False)
    state_path = tmp_path / "seen_ids.json"
    hasher = IdHasher("salt")
    http = FakeHttp([FakeResponse(200, {"ok": True})])
    monkeypatch.setattr(monitor.time, "sleep", lambda _: None)

    assert run(cfg, http, state_path, hasher) == 0
    assert len([c for c in http.calls if "sendMessage" in c[1]]) == 1
    stored = set(monitor.load_state(state_path)[0])
    assert hasher.digest("alpha", "1") in stored
    assert hasher.digest("beta", "2") in stored  # suppressed duplicate is remembered
    url_hash = hasher.digest("url", normalize_url("https://example.com/task/1"))
    assert url_hash not in stored  # link hashes live in their own file
    assert url_hash in set(monitor.load_state(monitor.url_state_path(state_path))[0])


def test_run_skips_url_seen_in_previous_run(monkeypatch, tmp_path: Path):
    items = [Item(source="beta", badge="[B]", uid="9", title="Already alerted", url="https://example.com/task/9")]
    monkeypatch.setattr(monitor, "build_registry", lambda cfg: _two_source_registry([], items))
    cfg = make_config(dry_run=False, tg_bot_token="token", tg_chat_id="chat", seed_on_first_run=False)
    state_path = tmp_path / "seen_ids.json"
    hasher = IdHasher("salt")
    url_hash = hasher.digest("url", normalize_url("https://example.com/task/9"))
    urls_path = monitor.url_state_path(state_path)
    urls_path.write_text('["' + url_hash + '"]', encoding="utf-8")
    http = FakeHttp()

    assert run(cfg, http, state_path, hasher) == 0
    assert http.calls == []
    stored = set(monitor.load_state(state_path)[0])
    assert hasher.digest("beta", "9") in stored
    assert url_hash in set(monitor.load_state(urls_path)[0])


def test_link_hashes_do_not_reduce_item_history_cap(monkeypatch, tmp_path: Path):
    items = [_seed_item(i) for i in range(1, 4)]
    monkeypatch.setattr(monitor, "build_registry", lambda cfg: _fake_registry(items))
    monkeypatch.setattr(monitor, "MAX_SEEN_IDS", 2)
    monkeypatch.setattr(monitor, "MAX_SEEN_URLS", 2)
    cfg = make_config(dry_run=False, tg_bot_token="token", tg_chat_id="chat", seed_on_first_run=False, max_alerts_per_run=10)
    state_path = tmp_path / "seen_ids.json"
    hasher = IdHasher("salt")
    http = FakeHttp([FakeResponse(200, {"ok": True}) for _ in range(3)])
    monkeypatch.setattr(monitor.time, "sleep", lambda _: None)

    assert run(cfg, http, state_path, hasher) == 0
    item_hashes = monitor.load_state(state_path)[0]
    url_hashes = monitor.load_state(monitor.url_state_path(state_path))[0]
    assert len(item_hashes) == 2
    assert len(url_hashes) == 2
    assert set(item_hashes) == {hasher.digest("demo", str(i)) for i in (1, 2)}
    assert set(url_hashes) == {
        hasher.digest("url", normalize_url(f"https://example.com/{i}")) for i in (1, 2)
    }


# --------------------------------------------------------------------------- #
# Alert priority (reward, freshness, direct source)
# --------------------------------------------------------------------------- #


def test_reward_value_parses_formatted_rewards():
    assert reward_value("$50") == 50.0
    assert reward_value("10 USDC · Base") == 10.0
    assert reward_value("1,250 USD") == 1250.0
    assert reward_value("€20") == pytest.approx(22.0)
    assert reward_value("500 MYSTERY") == 250.0
    assert reward_value(None) == 0.0
    assert reward_value("") == 0.0


def test_priority_score_rewards_reward_freshness_and_direct_source():
    now = 1_800_000_000.0
    base = dict(source="opire", badge="[Opire]", uid="1", title="T", url="https://example.com/1")
    high = Item(reward="$200", created_ts=now, **base)
    low = Item(reward="$1", created_ts=now - 10 * 86400, **base)
    old_direct = Item(reward="$200", created_ts=now - 8 * 86400, **base)
    fresh_direct = Item(reward="$200", created_ts=now, **base)
    fresh_aggregator = Item(reward="$200", created_ts=now, **{**base, "source": "jobbi", "badge": "[Jobbi]"})
    assert priority_score(high, now) > priority_score(low, now)
    assert priority_score(fresh_direct, now) > priority_score(old_direct, now)
    assert priority_score(fresh_direct, now) > priority_score(fresh_aggregator, now)
    assert 0 <= priority_score(low, now) <= 4
    assert priority_score(Item(**base), now) == pytest.approx(1.25)  # no reward/date, direct


def test_max_alerts_per_run_picks_highest_priority_item(monkeypatch, tmp_path: Path, capsys):
    now = monitor.time.time()
    aggregator_item = Item(
        source="jobbi", badge="[Jobbi]", uid="agg", title="Old low aggregator",
        url="https://example.com/agg", reward="$2", created_ts=now - 5 * 86400,
    )
    direct_item = Item(
        source="opire", badge="[Opire]", uid="direct", title="New high direct",
        url="https://example.com/direct", reward="$300", created_ts=now - 60,
    )
    items = [aggregator_item, direct_item]
    monkeypatch.setattr(monitor, "build_registry", lambda cfg: _fake_registry(items))
    cfg = make_config(dry_run=True, seed_on_first_run=False, max_alerts_per_run=1)
    state_path = tmp_path / "seen_ids.json"
    hasher = IdHasher("salt")

    assert run(cfg, FakeHttp(), state_path, hasher) == 0
    out = capsys.readouterr().out
    assert out.count("--- ALERT ") == 1
    assert "New high direct" in out
    assert "Old low aggregator" not in out


def test_direct_source_wins_dedupe_over_aggregator():
    cfg = make_config(
        enable_jobbi=True, enable_opire=True, enable_agentswarm=False,
        enable_arcbounty=False, enable_widespread=False, enable_dailydollar=False,
    )
    names = [spec.name for spec in build_registry(cfg) if spec.name in {"jobbi", "opire"}]
    assert names == ["opire", "jobbi"]
