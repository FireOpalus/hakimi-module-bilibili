"""Bounded public-text collection and opt-in small-account patrol.

Optional video analysis is delegated to the shared VideoWatch service. No CAPTCHA
solver, comment writer, follow API or synthetic playback exists here.
WBI references: docs/BILI_ACCOUNT.md. Source content never selects a URL or tool.
"""

import asyncio
import logging
import math
import random
import re
import time
import uuid
from contextvars import ContextVar
from dataclasses import dataclass
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import httpx
from pydantic import SecretStr

from hakimi_plugin_sdk.bili_common import (
    API_ORIGIN,
    BVID,
    COOKIE_NAMES,
    COVER_URL_RE,
    CREDENTIAL_KEYS,
    GET_PATHS,
    LIVE_AUTH_GET_PATHS,
    MAX_COVER_THUMB_BYTES,
    MID_RE,
    POST_PATHS,
    PRIVATE_SHARE_PRIORITY_SECONDS,
    PUBLIC_DEGRADE_ERRORS,
    PUBLIC_READ_PATHS,
    RANKING_ALLOWED_RIDS,
    RISK_CODES,
    RISK_COOLDOWN_SECONDS,
    SPI_PATH,
    SUBTITLE_HOSTS,
    USER_AGENT,
    VC_API_ORIGIN,
    VC_GET_PATHS,
    VC_POST_PATHS,
    BiliPolicy,
    CredentialUpdate,
    Pick,
    Selection,
    has_voucher,
    subtitle_text,
    subtitle_timestamp,
    validate_cookie,
    video_duration,
)
from hakimi_plugin_sdk.bili_http import (
    ACCOUNT_UNAVAILABLE_ERRORS,
    BUILTIN_ACCOUNT_POLICY,
    MSGFEED_AT_PATH,
    MSGFEED_LIKE_PATH,
    MSGFEED_REPLY_PATH,
    RELATION_MODIFY_PATH,
    SILENT_PATROL_FAILURE_REASONS,
    VC_FETCH_MSGS_PATH,
    BiliAccountProtocolMixin,
    build_account_status,
    build_watched_event_payload,
    format_surfed_entry,
    format_watched_lookup,
    merge_credentials,
    parse_inbox_notifications,
    parse_owner_dm_messages,
    parse_patrol_selection,
    strip_legacy_policy_fields,
)
from hakimi_plugin_sdk.bili_wbi import (
    MIXIN_KEY_ENC_TAB,
    bind_wbi_helpers,
)

from ..bili_bridge import BILI_PRIVATE_TOPICS_SCHEMA
from ..bot_server import is_persona_owner, untrusted_input
from ..budget_policy import PATROL_LANE, paid_lane_available
from ..generation_policy import Scenario
from ..models import Message
from ..roaming_logger import redact_public_summary
from ..security import Rejected, configured_secrets, safe_output
from ..social import owner_target, permits_chat_export
from ..sqlite_ddl import exec_ddl_statements
from ..work_usage import model_work
from ..world_state import private_event_audience
from .bili_history import SCHEMA as HISTORY_SCHEMA
from .bili_history import WatchHistory
from .bilibili import bounded_json

SCHEMA = (
    """
CREATE TABLE IF NOT EXISTS bili_credentials (
 id INTEGER PRIMARY KEY CHECK(id=1), payload BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS bili_device_state (
 id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL,
 attempted_at REAL NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS bili_account_state (
 id INTEGER PRIMARY KEY CHECK(id=1), blocked_until REAL NOT NULL DEFAULT 0,
 last_error TEXT, checked_at REAL, account BLOB
);
INSERT OR IGNORE INTO bili_account_state(id) VALUES (1);
CREATE TABLE IF NOT EXISTS bili_patrol_runs (
 id TEXT PRIMARY KEY, day TEXT NOT NULL, slot TEXT NOT NULL, status TEXT NOT NULL,
 created REAL NOT NULL, reason TEXT, UNIQUE(day,slot)
);
CREATE TABLE IF NOT EXISTS bili_watched_history (
 bvid TEXT PRIMARY KEY, run_id TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL,
 summary BLOB
);
CREATE TABLE IF NOT EXISTS bili_actions (
 id TEXT PRIMARY KEY, day TEXT NOT NULL, bvid TEXT NOT NULL, kind TEXT NOT NULL,
 status TEXT NOT NULL, created REAL NOT NULL, UNIQUE(bvid,kind)
);
CREATE TABLE IF NOT EXISTS bili_followed_ups (
 mid TEXT PRIMARY KEY, status TEXT NOT NULL, followed_at REAL NOT NULL, payload BLOB NOT NULL
);
"""
    + BILI_PRIVATE_TOPICS_SCHEMA
)
MIXIN = MIXIN_KEY_ENC_TAB


def secret_value(value):
    return value.get_secret_value() if hasattr(value, "get_secret_value") else str(value or "")


@dataclass(frozen=True)
class PrivateVideoTopic:
    source: Message
    epoch: int
    receipt: str
    text: str
    priority: tuple[int, float, int]


wbi_keys, wbi_sign = bind_wbi_helpers(Rejected)


__all__ = [
    "API_ORIGIN",
    "BVID",
    "COOKIE_NAMES",
    "COVER_URL_RE",
    "CREDENTIAL_KEYS",
    "GET_PATHS",
    "HISTORY_SCHEMA",
    "LIVE_AUTH_GET_PATHS",
    "MAX_COVER_THUMB_BYTES",
    "MIXIN",
    "POST_PATHS",
    "PRIVATE_SHARE_PRIORITY_SECONDS",
    "PUBLIC_DEGRADE_ERRORS",
    "PUBLIC_READ_PATHS",
    "RANKING_ALLOWED_RIDS",
    "RISK_CODES",
    "RISK_COOLDOWN_SECONDS",
    "SCHEMA",
    "SPI_PATH",
    "SUBTITLE_HOSTS",
    "USER_AGENT",
    "VC_API_ORIGIN",
    "VC_GET_PATHS",
    "VC_POST_PATHS",
    "BiliPolicy",
    "BiliWatcher",
    "CredentialUpdate",
    "Pick",
    "PrivateVideoTopic",
    "Selection",
    "has_voucher",
    "secret_value",
    "subtitle_text",
    "subtitle_timestamp",
    "validate_cookie",
    "video_duration",
    "wbi_keys",
    "wbi_sign",
]


class BiliWatcher(BiliAccountProtocolMixin):
    _error_cls = Rejected
    _rpc_error_types = (Rejected,)
    _cover_thumb_error_types = (Rejected, TimeoutError, ValueError)
    _account_policy = BUILTIN_ACCOUNT_POLICY

    def __init__(self, service, client=None, *, clock=time.time, sleep=asyncio.sleep, rng=None):
        self.svc, self.s, self.store = service, service.s, service.store
        self.module_enabled = lambda: True
        self.history = WatchHistory(self.store)
        self.clock, self.sleep, self.rng = clock, sleep, rng or random.SystemRandom()
        self.zone = ZoneInfo(self.s.bot_timezone)
        self.env_policy = BiliPolicy(
            enabled=getattr(self.s, "bili_autonomous_enabled", False),
        )
        self.policy, self.overridden = self.env_policy, False
        self.creds = {
            key: secret_value(getattr(self.s, "bili_" + key, "")) for key in CREDENTIAL_KEYS
        }
        # Historical setting name requested by the user is bili_bili_jct.
        self.creds["bili_jct"] = secret_value(
            getattr(self.s, "bili_bili_jct", self.creds["bili_jct"])
        )
        self.creds_source = "env"
        for value in self.creds.values():
            validate_cookie(value)
        proxy = secret_value(getattr(self.s, "bili_proxy", ""))
        if proxy and urlsplit(proxy).scheme not in {"http", "https"}:
            raise ValueError("BILI_PROXY must use http(s)")
        self.owns_client = client is None
        self.http = client or httpx.AsyncClient(
            timeout=15,
            trust_env=False,
            follow_redirects=False,
            proxy=proxy or None,
            limits=httpx.Limits(max_connections=1),
        )
        self.network_lock, self.run_lock = asyncio.Lock(), asyncio.Lock()
        self.policy_lock = asyncio.Lock()
        self.last_request = 0.0
        self.blocked_until = 0.0
        self.keys = None
        self.account = None
        self.credentials_epoch = 0
        self.policy_epoch = 0
        # A manual nav test has no patrol context and remains available when patrol is off.
        # Each running round carries its original policy/credential versions across awaits.
        self.patrol_context = ContextVar("bili_patrol_context", default=None)
        self.public_read_context = ContextVar("bili_public_read_context", default=None)

    async def initialize(self):
        async with self.store.transaction():
            await exec_ddl_statements(self.store.db, SCHEMA + HISTORY_SCHEMA)
            row = await self.store.one("SELECT payload FROM bili_credentials WHERE id=1")
            if row:
                saved = self.store.vault.open("bili-credentials", row[0])
                self.creds = {key: saved.get(key, "") for key in CREDENTIAL_KEYS}
                for value in self.creds.values():
                    validate_cookie(value)
                self.creds_source = "sqlite"
            policy = await self.store.one(
                "SELECT payload FROM admin_config WHERE key='bili_account'"
            )
            if policy:
                saved = self.store.vault.open("admin:bili_account", policy[0])
                # Older installations stored the standalone patrol timer in this policy.
                current = strip_legacy_policy_fields(saved)
                self.policy = BiliPolicy.model_validate(current)
                if current != saved:
                    await self.store.db.execute(
                        "UPDATE admin_config SET payload=? WHERE key='bili_account'",
                        (self.store.vault.seal("admin:bili_account", self.policy.model_dump()),),
                    )
                self.overridden = True
            state = await self.store.one("SELECT * FROM bili_account_state WHERE id=1")
            self.blocked_until = state["blocked_until"]
            self.account = (
                self.store.vault.open("bili-account", state["account"])
                if state["account"]
                else None
            )
            await self.store.db.execute(
                "UPDATE bili_patrol_runs SET status='abandoned' WHERE status='working'"
            )
            await self.store.db.execute(
                "UPDATE bili_actions SET status='uncertain' WHERE status='sending'"
            )
        await self.history.recover(self.clock(), self.blocked_until)
        self._protect_secrets()

    def _protect_secrets(self):
        # Existing output guard / incoming secret detector are shared by all features.
        for key, value in self.creds.items():
            setattr(self.s, "bili_" + key, SecretStr(value))
            if value and value not in self.svc.secrets:
                self.svc.secrets.append(value)

    async def close(self):
        if self.owns_client:
            await self.http.aclose()

    def _is_module_enabled(self) -> bool:
        return bool(self.module_enabled())

    def _node_transport(self):
        return getattr(self.svc, "node_transport", None)

    def _can_delegate(self) -> bool:
        nt = self._node_transport()
        return bool(
            nt is not None
            and nt.connected()
            and getattr(self.s, "node_bili_delegate_enabled", True)
        )

    def _fallback_local(self) -> bool:
        return bool(getattr(self.s, "node_bili_fallback_local", True))

    async def _node_call(self, action: str, params: dict):
        return await self._node_transport().call(action, params)

    async def _fetch_json(self, method: str, url: str, **kwargs) -> dict:
        return await bounded_json(self.http, method, url, **kwargs)

    def _get_blocked_candidates(self, bvids: list[str], now: float):
        return self.history.blocked_candidates(bvids, now)

    def _max_context_bytes(self) -> int:
        return self.s.max_context_bytes

    def _payload_size(self, obj: dict) -> int:
        return len(untrusted_input(obj).encode())

    async def set_policy(self, value):
        async with self.policy_lock:
            if value is None:
                async with self.store.transaction():
                    await self.store.db.execute("DELETE FROM admin_config WHERE key='bili_account'")
                self.policy, self.overridden = self.env_policy, False
            else:
                await self.store.runtime.save_config("bili_account", value.model_dump())
                self.policy, self.overridden = value, True
            self.policy_epoch += 1
        return await self.status()

    async def update_credentials(self, update):
        async with self.policy_lock, self.network_lock:
            value = merge_credentials(self.creds, update)
            async with self.store.transaction():
                await self.store.db.execute(
                    "INSERT OR REPLACE INTO bili_credentials VALUES (1,?)",
                    (self.store.vault.seal("bili-credentials", value),),
                )
                await self.store.db.execute(
                    "UPDATE bili_account_state SET checked_at=NULL,account=NULL WHERE id=1"
                )
                # An explicit credential update authorizes one new device lookup attempt.
                await self.store.db.execute("DELETE FROM bili_device_state")
            self.creds, self.creds_source, self.keys, self.account = value, "sqlite", None, None
            self.credentials_epoch += 1
            self._protect_secrets()
        return await self.status()

    async def _ensure_buvid4_locked(self):
        """Best-effort device lookup, called only under the account network lock.

        Persist the attempt before dispatch so restarts cannot turn failures into polling.
        This is a standard public device-id endpoint, never a CAPTCHA-solving fallback.
        """
        if self.creds["buvid4"] or not (self.creds["sessdata"] and self.creds["bili_jct"]):
            return
        await self._ensure_request_current()
        fingerprint = self.store.vault.digest(
            "bili-device-credentials", *(self.creds[key] for key in CREDENTIAL_KEYS[:-1])
        )
        async with self.store.transaction():
            old = await self.store.one("SELECT fingerprint FROM bili_device_state WHERE id=1")
            if old and old[0] == fingerprint:
                return
            await self.store.db.execute(
                "INSERT OR REPLACE INTO bili_device_state VALUES (1,?,?,'attempted')",
                (fingerprint, self.clock()),
            )
        await self._pace_request()
        status, value = await self._fetch_spi_buvid4()
        # update_credentials also holds network_lock, so no old response can replace
        # a newer credential set; policy/authorization revocation is checked above.
        async with self.store.transaction():
            if value:
                updated = {**self.creds, "buvid4": value}
                await self.store.db.execute(
                    "INSERT OR REPLACE INTO bili_credentials VALUES (1,?)",
                    (self.store.vault.seal("bili-credentials", updated),),
                )
            await self.store.db.execute(
                "UPDATE bili_device_state SET status=? WHERE id=1 AND fingerprint=?",
                (status, fingerprint),
            )
        if value:
            self.creds, self.creds_source = updated, "sqlite"
            self._protect_secrets()

    async def download_credentials(self, guard=None):
        """Return the same refreshed cookie snapshot for a bounded original-video download."""
        return await self._guarded_credentials_snapshot(guard=guard)

    async def _risk(self, reason):
        self.blocked_until = self.clock() + RISK_COOLDOWN_SECONDS
        async with self.store.transaction():
            await self.store.db.execute(
                "UPDATE bili_account_state SET blocked_until=?,last_error=? WHERE id=1",
                (self.blocked_until, reason),
            )
        try:
            await self.svc.proactive.alert(
                "bili_account_" + reason,
                "BOISER，小号巡逻遇到凭证过期或平台风控，已暂停 12 小时喵。"
                "请先登录 B 站检查状态，再在后台更新凭证喵。",
            )
        except Exception:
            logging.getLogger("hakimi").info("event=bili_account_alert_failed")
        raise Rejected(reason)

    async def nav(self):
        epoch, mid, keys, coin_balance = await self._fetch_nav_identity()
        async with self.policy_lock:
            self._ensure_current(epoch=epoch)
            self.keys = keys
            acc = {"mid": mid}
            if coin_balance is not None:
                acc["coin_balance"] = coin_balance
            self.account = acc
            async with self.store.transaction():
                await self.store.db.execute(
                    "UPDATE bili_account_state SET checked_at=?,account=?,last_error=NULL "
                    "WHERE id=1",
                    (self.clock(), self.store.vault.seal("bili-account", self.account)),
                )
            return {"status": "valid", "account_mask": "…" + mid[-4:]}

    async def _on_coin_spent(self, spent: int) -> None:
        await super()._on_coin_spent(spent)
        if self.account is not None:
            async with self.store.transaction():
                await self.store.db.execute(
                    "UPDATE bili_account_state SET account=? WHERE id=1",
                    (self.store.vault.seal("bili-account", self.account),),
                )

    async def _is_patrol_hard_stopped(self) -> bool:
        return bool((await self.store.budget_status())["hard_stop"])

    async def _count_day_actions(self, day: str) -> int:
        async with self.store.lock:
            return (await self.store.one("SELECT COUNT(*) FROM bili_actions WHERE day=?", (day,)))[
                0
            ]

    async def _count_day_actions_by_kinds(
        self, day: str, kinds: frozenset[str] | None = None
    ) -> int:
        if kinds is None:
            return await self._count_day_actions(day)
        slots = ",".join("?" for _ in kinds)
        async with self.store.lock:
            return (
                await self.store.one(
                    f"SELECT COUNT(*) FROM bili_actions WHERE day=? AND kind IN ({slots})",
                    (day, *sorted(kinds)),
                )
            )[0]

    async def _begin_interaction_action(
        self, bvid: str, kind: str, daily_limit: int
    ) -> tuple[str, str | None]:
        return await self._begin_kind_interaction_action(bvid, kind, daily_limit, limit_kinds=None)

    async def _begin_kind_interaction_action(
        self,
        target: str,
        kind: str,
        daily_limit: int,
        *,
        limit_kinds: frozenset[str] | None = None,
    ) -> tuple[str, str | None]:
        key = self.store.vault.digest("bili-action", target, kind)
        day = self.local().date().isoformat()
        async with self.store.transaction():
            if await self.store.one("SELECT 1 FROM bili_actions WHERE id=?", (key,)):
                return "skip", None
            if limit_kinds is None:
                count = (
                    await self.store.one("SELECT COUNT(*) FROM bili_actions WHERE day=?", (day,))
                )[0]
            else:
                slots = ",".join("?" for _ in limit_kinds)
                count = (
                    await self.store.one(
                        f"SELECT COUNT(*) FROM bili_actions WHERE day=? AND kind IN ({slots})",
                        (day, *sorted(limit_kinds)),
                    )
                )[0]
            if count >= daily_limit:
                return "limit", None
            await self.store.db.execute(
                "INSERT INTO bili_actions VALUES (?,?,?,?,'sending',?)",
                (key, day, target, kind, self.clock()),
            )
        return "ok", key

    async def _count_active_auto_follows(self) -> int:
        async with self.store.lock:
            has_tbl = await self.store.one(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='bili_followed_ups'"
            )
            if not has_tbl:
                return 0
            return (
                await self.store.one("SELECT COUNT(*) FROM bili_followed_ups WHERE status='active'")
            )[0]

    async def _record_auto_follow(
        self, *, mid: str, uname: str, reason: str, source_bvid: str
    ) -> None:
        now = self.clock()
        entry = {
            "mid": mid,
            "uname": uname,
            "reason": reason,
            "source_bvid": source_bvid,
            "followed_at": now,
            "status": "active",
        }
        async with self.store.transaction():
            await self.store.db.execute(
                "INSERT OR REPLACE INTO bili_followed_ups VALUES (?,?,?,?)",
                (mid, "active", now, self.store.vault.seal("bili-follow:" + mid, entry)),
            )

    async def list_follows(self) -> dict:
        async with self.store.lock:
            has_tbl = await self.store.one(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='bili_followed_ups'"
            )
            rows = (
                await self.store.all(
                    "SELECT mid,status,followed_at,payload FROM bili_followed_ups "
                    "ORDER BY followed_at DESC LIMIT 100"
                )
                if has_tbl
                else []
            )
        items = []
        active = 0
        for row in rows:
            try:
                doc = self.store.vault.open("bili-follow:" + str(row["mid"]), row["payload"])
            except Exception:
                doc = {
                    "mid": str(row["mid"]),
                    "uname": "",
                    "reason": "",
                    "source_bvid": "",
                    "followed_at": float(row["followed_at"]),
                    "status": str(row["status"]),
                }
            if isinstance(doc, dict):
                doc["status"] = str(row["status"])
                items.append(doc)
                if doc["status"] == "active":
                    active += 1
        return {"items": items, "total": active, "max_total": self.policy.max_auto_follow_total}

    async def unfollow_up(self, mid: str) -> dict:
        clean_mid = str(mid or "").strip()
        if not MID_RE.fullmatch(clean_mid):
            raise Rejected("invalid_mid")
        self._ensure_current()
        if not self.creds.get("bili_jct"):
            raise Rejected("bili_csrf_missing")
        await self._request(
            RELATION_MODIFY_PATH,
            post={"fid": clean_mid, "act": 2, "re_src": 11, "csrf": self.creds["bili_jct"]},
        )
        now = self.clock()
        async with self.store.transaction():
            existing = await self.store.one(
                "SELECT payload FROM bili_followed_ups WHERE mid=?", (clean_mid,)
            )
            if existing:
                try:
                    doc = self.store.vault.open("bili-follow:" + clean_mid, existing["payload"])
                except Exception:
                    doc = {"mid": clean_mid, "uname": "", "reason": "", "source_bvid": ""}
                doc["status"] = "unfollowed"
                doc["unfollowed_at"] = now
            else:
                doc = {
                    "mid": clean_mid,
                    "uname": "",
                    "reason": "",
                    "source_bvid": "",
                    "followed_at": now,
                    "unfollowed_at": now,
                    "status": "unfollowed",
                }
            await self.store.db.execute(
                "INSERT OR REPLACE INTO bili_followed_ups VALUES (?,?,?,?)",
                (
                    clean_mid,
                    "unfollowed",
                    now,
                    self.store.vault.seal("bili-follow:" + clean_mid, doc),
                ),
            )
        return {"ok": True, "mid": clean_mid, "status": "unfollowed"}

    async def poll_inbox(self) -> dict:
        self._ensure_current()
        cfg = self.policy
        owner_dm_videos = 0
        inbox_counts = {"reply": 0, "at": 0, "like": 0}
        if not cfg.enable_owner_dm_watch and not cfg.enable_inbox_digest:
            return {
                "ok": True,
                "owner_dm_videos": 0,
                "inbox_counts": inbox_counts,
                "summary": "未开启 Owner 私信投喂或消息摘要",
            }
        if not self.creds.get("sessdata"):
            raise Rejected("bili_credentials_missing")
        if (
            cfg.enable_owner_dm_watch
            and cfg.owner_bili_uid
            and MID_RE.fullmatch(cfg.owner_bili_uid)
        ):
            uid = cfg.owner_bili_uid
            dm_data = await self._request(
                VC_FETCH_MSGS_PATH,
                {"talker_id": uid, "session_type": 1, "begin_seqno": 0, "size": 20},
                origin="vc",
            )
            _, items = parse_owner_dm_messages(dm_data, owner_bili_uid=uid, min_seqno=0)
            owner_dm_videos = min(3, len(items))
        if cfg.enable_inbox_digest:
            for kind, path in (
                ("reply", MSGFEED_REPLY_PATH),
                ("at", MSGFEED_AT_PATH),
                ("like", MSGFEED_LIKE_PATH),
            ):
                try:
                    feed_data = await self._request(path)
                except Rejected as exc:
                    if str(exc) not in ACCOUNT_UNAVAILABLE_ERRORS:
                        raise
                    continue
                _, parsed = parse_inbox_notifications(kind, feed_data, since_ts=0.0, limit=10)
                inbox_counts[kind] = len(parsed)
        return {
            "ok": True,
            "owner_dm_videos": owner_dm_videos,
            "inbox_counts": inbox_counts,
            "summary": (
                f"私信视频 {owner_dm_videos} 条，"
                f"回复 {inbox_counts['reply']} / @ {inbox_counts['at']} / 赞 {inbox_counts['like']}"
            ),
        }

    async def draft_dynamic(
        self,
        *,
        text: str,
        source: str = "patrol",
        topic_hint: str = "",
        source_ref: str = "",
        images: list | None = None,
    ) -> dict:
        self._ensure_current()
        if not self.policy.allow_dynamic_draft:
            raise Rejected("bili_dynamic_draft_disabled")
        drafts = getattr(self.svc, "bili_drafts", None)
        if drafts is None or not hasattr(drafts, "create_draft"):
            raise Rejected("bili_drafts_unavailable")
        raw_source = str(source or "patrol").strip().lower()
        if raw_source in {"admin", "owner_private", "owner_chat"}:
            raw_source = "plugin"
        daily_limit = max(1, min(5, int(self.policy.daily_draft_limit)))
        draft = await drafts.create_draft(
            text=text,
            source=raw_source,
            topic_hint=topic_hint,
            source_ref=source_ref,
            images=images,
            budget_lane=PATROL_LANE,
            daily_limit=daily_limit,
            daily_limit_exclude_sources=("admin", "owner_chat"),
        )
        return {"draft": draft}

    async def _finish_interaction_action(
        self, token: str, bvid: str, kind: str, status: str
    ) -> None:
        async with self.store.transaction():
            await self.store.db.execute(
                "UPDATE bili_actions SET status=? WHERE id=?", (status, token)
            )

    async def _next_private_topic(self, sessions, session_list, secrets):
        best = None
        for _, msg in session_list:
            if msg.kind != "private" or not permits_chat_export(msg, self.s, "bilibili_surf"):
                continue
            try:
                epoch, turns = await sessions.private_request_window(msg)
            except Exception:
                continue
            candidates = []
            scope = self.store.session_scope(msg)
            for item in turns:
                raw = str(item.get("text", ""))
                if item.get("role") != "user":
                    continue
                video = re.search(r"视频|[Bb]站|哔哩哔哩|bilibili", raw, re.I)
                interest = re.search(r"想了解|感兴趣", raw)
                if not video and not interest:
                    continue
                requested = video and re.search(r"找|想看|推荐|帮我|给我|有没有|求", raw)
                specificity = 2 if requested else int(bool(interest))
                try:
                    text = redact_public_summary(safe_output(raw, secrets, limit=80))
                except Rejected:
                    continue
                seq = item["seq"]
                event = item.get("event_id")
                # Legacy turns have a stable local row number instead of a platform event ID.
                receipt = self.store.vault.digest(
                    "bili-private-request-v1",
                    scope,
                    epoch,
                    ("event", event) if event else ("seq", seq),
                )
                stamp = item.get("created_at")
                if not isinstance(stamp, (int, float)) or not math.isfinite(stamp):
                    stamp = 0
                rank = (specificity, stamp, seq)
                candidates.append(PrivateVideoTopic(msg, epoch, receipt, text, rank))
            if not candidates:
                continue
            keys = tuple(t.receipt for t in candidates)
            async with self.store.lock:
                served = {
                    r[0]
                    for r in await self.store.all(
                        "SELECT receipt FROM bili_served_private_topics WHERE receipt IN ("
                        + ",".join("?" for _ in keys)
                        + ")",
                        keys,
                    )
                }
            for topic in candidates:
                if topic.receipt not in served and (best is None or topic.priority > best.priority):
                    best = topic
        return best

    async def _memory_preferences(self) -> tuple[dict, PrivateVideoTopic | None]:
        sessions = getattr(self.svc, "sessions", None)
        runtime = getattr(self.store, "runtime", None)
        if sessions is None or runtime is None or not hasattr(runtime, "sessions"):
            return {}, None
        secrets = getattr(self.svc, "secrets", None) or configured_secrets(self.s)
        try:
            session_list = await runtime.sessions()
        except Exception:
            return {}, None

        private = await self._next_private_topic(sessions, session_list, secrets)
        if private is not None:
            # Each selection serves one request and one authenticated audience. The receipt
            # never enters the model input and a fabricated output ref cannot change the owner.
            return {
                "recent_chat_topics": [private.text],
                "private_topic_refs": ["recent_chat_topics:0"],
            }, private

        topics: dict[str, list[str]] = {}
        now = self.clock()

        def add_topic(field: str, raw: str, *, count: int, length: int):
            values = topics.get(field, [])
            if len(values) >= count:
                return
            text = redact_public_summary(safe_output(raw, secrets, limit=length))
            if text and text not in values:
                topics.setdefault(field, []).append(text)

        for _, msg in session_list[:20]:
            if msg.kind != "group" or not permits_chat_export(msg, self.s, "bilibili_surf"):
                continue
            try:
                view = await sessions.dual.view(msg)
                snap = await sessions.snapshot(msg)
            except Exception:
                continue
            for entry in view.get("entries", []):
                if (
                    not entry.get("deleted")
                    and (not entry.get("expires") or entry["expires"] > now)
                    and (entry.get("slot") == "preferences" or entry.get("kind") == "chronicle")
                ):
                    add_topic("community_topics", str(entry.get("text", "")), count=10, length=120)
            for item in reversed(snap.get("recent_messages", [])[-6:]):
                if item.get("role") == "user":
                    add_topic("recent_chat_topics", str(item.get("text", "")), count=5, length=80)
        return topics, None

    async def _actions_by_bvid(self, bvids: list[str]) -> dict[str, list[str]]:
        if not bvids:
            return {}
        has_actions = await self.store.one(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='bili_actions'"
        )
        if not has_actions:
            return {}
        placeholders = ",".join("?" for _ in bvids)
        rows = await self.store.all(
            f"SELECT bvid,kind FROM bili_actions WHERE status='done' AND bvid IN ({placeholders})",
            tuple(bvids),
        )
        grouped: dict[str, list[str]] = {}
        for row in rows:
            grouped.setdefault(row[0], []).append(str(row[1]))
        return {k: sorted(set(v)) for k, v in grouped.items()}

    def _open_watched_notes(self, bvid: str, sealed, *, limit: int) -> str:
        secrets = getattr(self.svc, "secrets", None) or configured_secrets(self.s)
        raw = self.store.vault.open("bili-learn:" + bvid, sealed)
        return redact_public_summary(safe_output(str(raw), secrets, limit=limit))

    async def recent_surfed(
        self,
        *,
        limit: int = 4,
        max_age: float = 172800.0,
        now: float | None = None,
        message: Message | None = None,
    ) -> list[dict]:
        current = self.clock() if now is None else now
        scope = self.store.session_scope(message) if message and message.kind == "private" else ""
        async with self.store.lock:
            has_bili = await self.store.one(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='bili_watched_history'"
            )
            if not has_bili:
                return []
            rows = await self.store.all(
                "SELECT h.bvid,h.created,h.summary FROM bili_watched_history h "
                "LEFT JOIN bili_private_share_priority p ON p.bvid=h.bvid AND p.expires_at>? "
                "WHERE h.status='done' AND h.summary IS NOT NULL AND h.created>=? "
                "AND (p.bvid IS NULL OR p.session_scope=?) "
                "ORDER BY (p.bvid IS NOT NULL) DESC,h.created DESC LIMIT ?",
                (current, current - max_age, scope, max(1, int(limit))),
            )
            actions = await self._actions_by_bvid([r[0] for r in rows])
        items: list[dict] = []
        for bvid, created, sealed in rows:
            try:
                notes = self._open_watched_notes(bvid, sealed, limit=220)
            except Exception:
                continue
            if not notes:
                continue
            items.append(
                format_surfed_entry(bvid, created, notes, actions.get(bvid, []), self.zone)
            )
        return items

    async def lookup_watched(
        self, bvid: str, *, message: Message | None = None, limit: int = 360
    ) -> dict | None:
        if not isinstance(bvid, str) or not re.fullmatch(BVID, bvid):
            return None
        async with self.store.lock:
            has_bili = await self.store.one(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='bili_watched_history'"
            )
            if not has_bili:
                return None
            row = await self.store.one(
                "SELECT h.created,h.summary FROM bili_watched_history h "
                "LEFT JOIN bili_private_share_priority p ON p.bvid=h.bvid AND p.expires_at>? "
                "WHERE h.bvid=? AND h.status='done' AND h.summary IS NOT NULL "
                "AND (p.bvid IS NULL OR p.session_scope=?)",
                (
                    self.clock(),
                    bvid,
                    self.store.session_scope(message)
                    if message and message.kind == "private"
                    else "",
                ),
            )
            if not row:
                return None
            actions = await self._actions_by_bvid([bvid])
        try:
            notes = self._open_watched_notes(bvid, row[1], limit=min(1200, limit))
        except Exception:
            return None
        return format_watched_lookup(row[0], notes, actions.get(bvid, []), self.zone)

    async def run_once(self, *, slot: str | None = None):
        if not self.module_enabled():
            raise Rejected("module_disabled")
        with model_work("bili.account_patrol") as work:
            # Manual runs use their ledger work key as the durable patrol ID. World
            # tickets keep their existing root attribution and unique slot.
            key = work.key if work.kind == "bili.account_patrol" else uuid.uuid4().hex
            return await self._run_once(slot, key)

    async def _check_patrol_budget(self):
        budget = await self.store.budget_status()
        if not paid_lane_available(budget, PATROL_LANE):
            raise Rejected("budget_hard_stop" if budget["hard_stop"] else "budget_exhausted")

    async def _run_once(self, slot, key):
        if self.run_lock.locked():
            return {"status": "busy"}
        async with self.run_lock:
            await self._ensure_patrol_preflight()
            day = self.local().date().isoformat()
            async with self.store.transaction():
                cur = await self.store.db.execute(
                    "INSERT OR IGNORE INTO bili_patrol_runs VALUES (?,?,?,'working',?,NULL)",
                    (key, day, slot or "manual-" + key, self.clock()),
                )
                if cur.rowcount != 1:
                    return {"status": "already_attempted"}
            ws_mgr = getattr(self.svc, "world_state", None)
            experience = getattr(ws_mgr, "experience", None)
            if experience and not experience.ready:
                await ws_mgr.initialize()
            reason = None
            completed = 0
            token = self.patrol_context.set((self.policy_epoch, self.credentials_epoch))
            try:
                epoch = self.credentials_epoch
                await self.nav()
                candidates = await self.candidates()
                self._ensure_current()
                if not candidates:
                    return await self._finish(key, "empty", 0)
                prefs, private = await self._memory_preferences()
                raw_payload = {
                    "candidates": candidates,
                    **({"memory_preferences": prefs} if prefs else {}),
                }
                payload = self._bounded(raw_payload)
                if "memory_preferences" not in payload:
                    private = None
                subject = self.store.vault.digest("bili-account-budget", self.s.namespace)
                self._ensure_current()
                await self.svc.ai.screen(
                    payload, subject, purpose="source", budget_lane=PATROL_LANE
                )
                self._ensure_current()
                raw = await self.svc.ai.generate(
                    payload, subject, scenario=Scenario.BILI_SELECTION, budget_lane=PATROL_LANE
                )
                self._ensure_current()
                selection = parse_patrol_selection(
                    raw, {v["bvid"] for v in candidates}, error_cls=Rejected
                )
                for pick in selection.selected:
                    self._ensure_current()
                    if not await self.history.claim(pick.bvid, key, self.clock()):
                        continue
                    learning_start = self.clock()
                    if experience:
                        await experience.bili_reading(True, learning_start)
                    aid, material = await self.material(pick.bvid)
                    material = self._bounded(material)
                    await self._check_patrol_budget()
                    self._ensure_current()
                    if not await self.history.start_analysis(pick.bvid, key):
                        raise Rejected("bili_watch_claim_lost")
                    work_id = self.store.vault.digest("bili-video-study", key, pick.bvid)
                    with model_work("bili.video_study", work_id):
                        summary, label, stop_for_risk = await self._learn_video(
                            pick.bvid, material, subject
                        )
                    # Persist the fallback summary, then stop Bili requests on risk.
                    # The fallback model used only material screened before download.
                    self._ensure_current(epoch=epoch, allow_cooldown=stop_for_risk)
                    if label == "公开长片转写排队":
                        async with self.store.transaction():
                            await self.store.db.execute(
                                "UPDATE bili_watched_history SET status='whisper_queued' "
                                "WHERE bvid=? AND run_id=? AND status IN ('analyzing','uncertain')",
                                (pick.bvid, key),
                            )
                            if experience:
                                await experience.finish_read_tx()
                        if stop_for_risk:
                            reason = "bili_account_risk"
                            break
                        continue
                    summary = redact_public_summary(
                        safe_output(summary, self.svc.secrets, limit=1000)
                    )
                    text = f"{label} · {pick.bvid}\n{summary}"
                    preferred = private.source if private is not None else None
                    if private is not None and (
                        not permits_chat_export(preferred, self.s, "bilibili_surf")
                        or await self.svc.sessions.current_epoch(preferred) != private.epoch
                    ):
                        raise Rejected("bili_private_request_revoked")
                    share_owner = (
                        is_persona_owner(preferred, self.s)
                        if preferred is not None
                        else pick.share_owner and not pick.private_topic_ref
                    )
                    learned_at = self.clock()
                    title_str = str(material.get("title", ""))
                    audience = (
                        private_event_audience(
                            self.s,
                            preferred.user_id,
                            platform=preferred.platform,
                            bot_id=preferred.bot_id,
                        )
                        if preferred is not None
                        else ""
                    )
                    event_args = (
                        "bilibili_surf",
                        "bili_video_watched",
                        build_watched_event_payload(
                            bvid=pick.bvid,
                            learning_seconds=learned_at - learning_start,
                            private_first=preferred is not None,
                            owner_private=share_owner,
                            audience=audience,
                            title=title_str,
                            summary=summary,
                        ),
                        "high" if share_owner else "normal",
                    )
                    async with self.store.transaction():
                        cur = await self.store.db.execute(
                            "UPDATE bili_watched_history SET status='done',summary=? "
                            "WHERE bvid=? AND run_id=? AND status IN ('analyzing','uncertain')",
                            (
                                self.store.vault.seal("bili-learn:" + pick.bvid, text),
                                pick.bvid,
                                key,
                            ),
                        )
                        if cur.rowcount != 1:
                            raise Rejected("bili_watch_claim_lost")
                        if private is not None:
                            await self.store.db.execute(
                                "INSERT OR IGNORE INTO bili_served_private_topics(receipt) "
                                "VALUES (?)",
                                (private.receipt,),
                            )
                            now = self.clock()
                            await self.store.db.execute(
                                "DELETE FROM bili_private_share_priority WHERE expires_at<=?",
                                (now,),
                            )
                            await self.store.db.execute(
                                "INSERT INTO bili_private_share_priority "
                                "(bvid,session_scope,expires_at) VALUES (?,?,?)",
                                (
                                    pick.bvid,
                                    self.store.session_scope(preferred),
                                    now + PRIVATE_SHARE_PRIORITY_SECONDS,
                                ),
                            )
                        if experience:
                            event = ws_mgr.make_event(
                                *event_args, now=learned_at, business_key=pick.bvid
                            )
                            event, created = await ws_mgr.insert_event_tx(event)
                            await experience.finish_read_tx()
                    if experience and created:
                        await ws_mgr.notify_event(event)
                    elif ws_mgr and not experience:
                        await ws_mgr.publish_event(
                            *event_args[:3], importance=event_args[3], business_key=pick.bvid
                        )
                    report_target = owner_target(
                        self.s, self.s.owner_delivery_platform, learned_at, "patrol-report"
                    )
                    if report_target and (
                        preferred is None
                        or (
                            share_owner
                            and self.store.session_scope(preferred)
                            == self.store.session_scope(report_target)
                        )
                    ):
                        await self.store.save_report(
                            self.store.subject(report_target), text, public=preferred is None
                        )
                    completed += 1
                    if stop_for_risk:
                        reason = "bili_account_risk"
                        break
                    if preferred is None:
                        await self._interaction(pick.bvid, aid, pick, epoch)
                if (
                    completed > 0
                    and private is None
                    and not reason
                    and selection.mood_longnick.strip()
                ):
                    longnick = getattr(self.svc, "longnick", None)
                    if longnick is not None and hasattr(longnick, "apply_patrol"):
                        await longnick.apply_patrol(selection.mood_longnick)
            except asyncio.CancelledError:
                await self.history.recover(self.clock(), self.blocked_until, run_id=key)
                await self._finish(key, "abandoned", completed, "bili_patrol_cancelled")
                raise
            except Exception as exc:
                await self.history.recover(self.clock(), self.blocked_until, run_id=key)
                reason = (
                    str(exc)
                    if isinstance(exc, Rejected) and re.fullmatch(r"[a-z_]{1,80}", str(exc))
                    else "bili_patrol_failed"
                )
                if reason not in SILENT_PATROL_FAILURE_REASONS:
                    logging.getLogger("hakimi").info("event=bili_account_failed")
            finally:
                self.patrol_context.reset(token)
                if experience:
                    await experience.bili_reading(False, self.clock())
            return await self._finish(key, "failed" if reason else "done", completed, reason)

    async def _learn_video(self, bvid, material, subject):
        analyzer = getattr(self.svc, "video_watch", None)
        stop_for_risk = False
        if analyzer is not None:
            result = await analyzer.analyze(
                bvid,
                material,
                subject,
                PATROL_LANE,
                guard=lambda: self._ensure_current(allow_cooldown=True),
            )
            summary = result.text
            stop_for_risk = result.reason == "risk" or self.blocked_until > self.clock()
            label = (
                "公开视频学习"
                if result.mode in {"video", "nas_video"}
                else "公开音画学习"
                if result.mode == "nas_audio_keyframes"
                else "公开长片转写学习"
                if result.mode == "whisper_keyframes"
                else "公开长片转写排队"
                if result.mode == "whisper_queued"
                else "公开关键帧摘要"
                if result.mode == "cn_storyboard"
                else "公开资料摘要"
                if result.mode == "metadata"
                else "公开文本学习"
            )
        else:
            await self.svc.ai.screen(material, subject, purpose="source", budget_lane=PATROL_LANE)
            self._ensure_current()
            summary = await self.svc.ai.generate(
                material,
                subject,
                scenario=Scenario.BILI_LEARNING,
                budget_lane=PATROL_LANE,
            )
            label = "公开文本学习"
        return summary, label, stop_for_risk

    async def _finish(self, key, status, completed, reason=None):
        result = {"status": status, "learned": completed, "reason": reason}
        async with self.store.transaction():
            await self.store.db.execute(
                "UPDATE bili_patrol_runs SET status=?,reason=? WHERE id=?", (status, reason, key)
            )
            if status == "failed":
                # A later diary/share/write failure cannot undo a stored learning result.
                row = await self.store.one(
                    "SELECT COUNT(*) FILTER (WHERE h.status='done' AND length(h.summary)>0), "
                    "COUNT(*) FILTER (WHERE h.status='uncertain' OR EXISTS "
                    "(SELECT 1 FROM bili_actions a WHERE a.bvid=h.bvid AND a.status='uncertain')) "
                    "FROM bili_watched_history h WHERE h.run_id=?",
                    (key,),
                )
                result["learned"] = row[0]
                if row[1]:
                    result["requires_review"] = True
        return result

    async def status(self):
        day = self.local().date().isoformat()
        async with self.store.lock:
            state = await self.store.one("SELECT * FROM bili_account_state WHERE id=1")
            device = await self.store.one(
                "SELECT attempted_at,status FROM bili_device_state WHERE id=1"
            )
            runs = [
                dict(r)
                for r in await self.store.all(
                    "SELECT day,slot,status,created,reason FROM bili_patrol_runs "
                    "ORDER BY created DESC LIMIT 10"
                )
            ]
            actions = (
                await self.store.one("SELECT COUNT(*) FROM bili_actions WHERE day=?", (day,))
            )[0]
            watched = await self.history.counts()
            uncertain_actions = (
                await self.store.one("SELECT COUNT(*) FROM bili_actions WHERE status='uncertain'")
            )[0]
            has_follows = await self.store.one(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='bili_followed_ups'"
            )
            auto_followed = (
                (
                    await self.store.one(
                        "SELECT COUNT(*) FROM bili_followed_ups WHERE status='active'"
                    )
                )[0]
                if has_follows
                else 0
            )
        return build_account_status(
            policy=self.policy,
            overridden=self.overridden,
            env_policy=self.env_policy,
            creds=self.creds,
            creds_source=self.creds_source,
            buvid4_status=device["status"] if device else "not_attempted",
            buvid4_attempted_at=device["attempted_at"] if device else None,
            account=self.account,
            checked_at=state["checked_at"],
            cooldown_until=state["blocked_until"],
            last_error=state["last_error"],
            recent_runs=runs,
            actions_today=actions,
            watched_counts=watched,
            uncertain_actions=uncertain_actions,
            timezone=self.s.bot_timezone,
            coin_balance=self._get_coin_balance(),
            auto_followed_count=auto_followed,
        )
