"""Bilibili surf capability module (KR local or CN remote_node, MEDIUM attention)."""

from __future__ import annotations

import inspect
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ..budget_policy import PATROL_LANE
from ..config import Settings
from ..security import Rejected
from ..thinking_policy import ThinkingScene
from .actions import Action, ActionCall, Outcome
from .base import AttentionLevel, BaseModule, GoalResult, NodeRegion, sanitize_sensor_text
from .bili_schedule import BiliScheduleOptions
from .scheduling import ActivityQuota, LocalActivity

if TYPE_CHECKING:
    from ..bili_watcher import BiliWatcher
    from ..bilibili import Bilibili
    from ..models import Message

BackendMode = Literal["local", "remote_node"]


class BiliSearchArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    keyword: str = Field(min_length=1, max_length=80)
    search_type: Literal["video", "bili_user"] = "video"
    page: int = Field(default=1, ge=1, le=5)


class BiliTrendingArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    rid: str = Field(default="", max_length=24)


class BiliBrowseArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    kind: Literal["toview", "favorites", "history", "live_following", "rich_dynamics"] = (
        "rich_dynamics"
    )
    media_id: str = Field(default="", max_length=24)


class BiliDraftDynamicArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    text: str = Field(min_length=1, max_length=500)
    topic_hint: str = Field(default="", max_length=100)
    source_ref: str = Field(default="", max_length=80)


class BilibiliSurfModule(BaseModule):
    """Wraps local BiliWatcher/Bilibili or delegates to a remote CN node fetcher."""

    module_id: str = "bilibili_surf"
    thinking_scenes = (
        ThinkingScene("bilibili_summary", "视频摘要", output_cap="summary_output_tokens"),
        ThinkingScene("bili_selection", "候选挑选", output_tokens=1536),
        ThinkingScene("bili_learning", "学习心得", output_tokens=4096),
    )
    admin_panel = "bili"
    display_name = "B 站巡逻"
    description = "账号、视频订阅与巡逻日记"
    schedule_options = BiliScheduleOptions
    node_region: NodeRegion = "KR"
    attention_level: AttentionLevel = "MEDIUM"

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        watcher: BiliWatcher | None = None,
        bili: Bilibili | None = None,
        backend_mode: BackendMode = "local",
        remote_fetcher: Callable[..., Any] | None = None,
        node_transport: Any | None = None,
    ) -> None:
        super().__init__(settings)
        if backend_mode not in ("local", "remote_node"):
            raise ValueError(f"Unsupported backend_mode: {backend_mode}")
        self.watcher = watcher
        self.bili = bili
        self.backend_mode: BackendMode = backend_mode
        self.remote_fetcher = remote_fetcher
        self.node_transport = node_transport

    def admin_status(self, request):
        return {
            "autonomous": self.watcher.policy.enabled,
            "backend": self.backend_mode,
            "cn_delegate": bool(
                self.settings.node_bili_delegate_enabled
                and self.node_transport
                and self.node_transport.connected()
            ),
        }

    def actions(self) -> tuple[Action, ...]:
        return (
            Action(
                name="bili.patrol",
                description=(
                    "去 B 站首页推荐和关注动态逛一圈，挑 1～2 个感兴趣的视频细看并记下冲浪槽点"
                ),
                budget_lane=PATROL_LANE,
                effortful=True,
                window="active",
                quotas=(ActivityQuota("bili_patrols", "bili_patrols_unlimited"),),
                run=self.patrol,
                aliases=(("bilibili_surf", "patrol", False), ("bilibili_surf", "run_once", False)),
                unavailable=self.patrol_unavailable,
            ),
            Action(
                name="bili.search",
                description="在 B 站按关键词主动搜索视频或 UP 主（只读）",
                arguments=BiliSearchArgs,
                budget_lane=PATROL_LANE,
                effortful=False,
                window="active",
                origins=frozenset({"planner", "rule", "admin"}),
                run=self.search_action,
                unavailable=self.search_unavailable,
            ),
            Action(
                name="bili.trending",
                description="查看 B 站全站综合热门或指定分区排行榜（只读）",
                arguments=BiliTrendingArgs,
                budget_lane=PATROL_LANE,
                effortful=False,
                window="active",
                origins=frozenset({"planner", "rule", "admin"}),
                run=self.trending_action,
                unavailable=self.read_unavailable,
            ),
            Action(
                name="bili.browse",
                description="只读浏览 B 站稍后再看、收藏夹、观看历史、关注直播或图文动态",
                arguments=BiliBrowseArgs,
                budget_lane=PATROL_LANE,
                effortful=False,
                window="active",
                origins=frozenset({"planner", "rule", "admin"}),
                run=self.browse_action,
                unavailable=self.browse_unavailable,
            ),
            Action(
                name="bili.draft_dynamic",
                description="起草一条 B 站动态草稿提交给 Owner 审批（绝不直接公开发布）",
                arguments=BiliDraftDynamicArgs,
                budget_lane=PATROL_LANE,
                effortful=False,
                window="active",
                origins=frozenset({"planner", "rule", "admin"}),
                run=self.draft_dynamic_action,
                unavailable=self.draft_unavailable,
            ),
        )

    def local_activity(self, context, available, unfunded):
        if unfunded and "bili.patrol" in available:
            return LocalActivity(
                30,
                {
                    "action_name": "bili.patrol",
                    "delay_minutes": 1,
                    "ttl_minutes": 60,
                    "intent_note": "用可用的巡逻额度去看看首页和关注动态",
                },
                one_outstanding=True,
                focus=(self.attention_level, "curious"),
            )
        return None

    def local_focus(self, context, hour):
        if context.get("recent_bili_surfed") or hour in {13, 14, 20, 21}:
            return self.attention_level, "curious"
        return None

    async def on_switch(self, service):
        if not self.enabled:
            # In-flight reads must also observe a short off/on interval.
            service.bili_watcher.policy_epoch += 1
            await service.world_state.experience.bili_reading(False, service.life_engine.clock())

    def patrol_unavailable(self) -> str | None:
        if self.backend_mode == "remote_node":
            return None if self.remote_fetcher else "remote_fetcher_unconfigured"
        if self.watcher is None or not self.watcher.policy.enabled:
            return "bili_patrol_disabled"
        if not self.watcher.creds.get("sessdata"):
            return "bili_credentials_missing"
        if self.watcher.blocked_until > self.watcher.clock():
            return "bili_account_cooling_down"
        return None

    def read_unavailable(self) -> str | None:
        if self.watcher is None:
            return "bili_watcher_unconfigured"
        if not self.watcher.policy.enabled:
            return "bili_patrol_disabled"
        if self.watcher.blocked_until > self.watcher.clock():
            return "bili_account_cooling_down"
        return None

    def search_unavailable(self) -> str | None:
        base = self.read_unavailable()
        if base:
            return base
        assert self.watcher is not None
        if not self.watcher.policy.allow_search:
            return "bili_search_disabled"
        return None

    def browse_unavailable(self) -> str | None:
        base = self.read_unavailable()
        if base:
            return base
        assert self.watcher is not None
        if not self.watcher.creds.get("sessdata"):
            return "bili_credentials_missing"
        return None

    def draft_unavailable(self) -> str | None:
        if self.watcher is None:
            return "bili_watcher_unconfigured"
        if not self.watcher.policy.allow_dynamic_draft:
            return "bili_dynamic_draft_disabled"
        return self.read_unavailable()

    async def patrol(self, call: ActionCall) -> Outcome:
        res = await self.dispatch_goal(
            {"action_type": "patrol", "slot": "life-" + call.ticket["id"]}
        )
        run = res.artifacts.get("result", {})
        status = run.get("status")
        if res.reason == "bili_invalid_receipt" or run.get("requires_review"):
            return Outcome("uncertain", res.reason or run.get("reason") or "bili_review_required")
        if res.ok and status == "failed" and run.get("learned", 0) > 0:
            return Outcome("done", run.get("reason") or "patrol_partly_completed")
        if not res.ok or (self.backend_mode == "local" and status not in {"done", "empty"}):
            return Outcome(
                "gated_skip", res.reason or run.get("reason") or status or "patrol_unavailable"
            )
        return Outcome("done", res.reason or status or "patrol_completed")

    async def search_action(self, call: ActionCall) -> Outcome:
        if self.watcher is None:
            return Outcome("gated_skip", "bili_watcher_unconfigured")
        args = call.args
        try:
            res = await self.watcher.search(
                getattr(args, "keyword", ""),
                search_type=getattr(args, "search_type", "video"),
                page=getattr(args, "page", 1),
            )
        except Rejected as exc:
            return Outcome("gated_skip", str(exc))
        return Outcome("done", "search_completed", {"result": res})

    async def trending_action(self, call: ActionCall) -> Outcome:
        if self.watcher is None:
            return Outcome("gated_skip", "bili_watcher_unconfigured")
        rid = getattr(call.args, "rid", "") or None
        try:
            res = await self.watcher.trending(rid=rid)
        except Rejected as exc:
            return Outcome("gated_skip", str(exc))
        return Outcome("done", "trending_completed", {"result": res})

    async def browse_action(self, call: ActionCall) -> Outcome:
        if self.watcher is None:
            return Outcome("gated_skip", "bili_watcher_unconfigured")
        try:
            res = await self.watcher.browse(
                getattr(call.args, "kind", "rich_dynamics"),
                media_id=getattr(call.args, "media_id", ""),
            )
        except Rejected as exc:
            return Outcome("gated_skip", str(exc))
        return Outcome("done", "browse_completed", {"result": res})

    async def draft_dynamic_action(self, call: ActionCall) -> Outcome:
        if self.watcher is None:
            return Outcome("gated_skip", "bili_watcher_unconfigured")
        try:
            res = await self.watcher.draft_dynamic(
                text=getattr(call.args, "text", ""),
                source="patrol",
                topic_hint=getattr(call.args, "topic_hint", ""),
                source_ref=getattr(call.args, "source_ref", ""),
            )
        except Rejected as exc:
            return Outcome("gated_skip", str(exc))
        return Outcome("done", "draft_created", {"result": res})

    async def social_material(self, ticket: dict) -> str:
        if self.backend_mode == "remote_node":
            return await self.get_sensor_summary()
        return (await self.dispatch_goal({"id": ticket["id"], "action_type": "status"})).summary

    async def current_activity(self):
        if not self.watcher:
            return None
        store = self.watcher.store
        async with store.lock:
            ready = await store.one("SELECT 1 FROM sqlite_master WHERE name='bili_patrol_runs'")
            working = ready and await store.one(
                "SELECT 1 FROM bili_patrol_runs WHERE status='working' LIMIT 1"
            )
        return "bili_patrol" if working else None

    async def public_patrol_entry(self, event):
        if event.event_type not in {"bili_video_watched", "bili_mc_inspiration"}:
            return None
        bvid = event.payload.get("bvid", "")
        entry = None
        if self.watcher and not event.payload.get("private_first"):
            entry = await self.watcher.lookup_watched(bvid, limit=1200)
        # The same business key was used by the pre-event diary writer.
        return "bili-account:" + bvid, entry["prior_patrol_notes"] if entry else ""

    async def context_data(self, *, limit: int, now: float, message: Message | None = None) -> dict:
        if self.watcher:
            return {
                "recent_bili_surfed": await self.watcher.recent_surfed(
                    limit=limit, now=now, message=message
                )
            }
        return {}

    async def _call_remote(self, request: dict[str, Any]) -> Any:
        if self.remote_fetcher is None:
            return None
        sig = inspect.signature(self.remote_fetcher)
        positional = [
            p
            for p in sig.parameters.values()
            if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD, p.VAR_POSITIONAL)
        ]
        result = self.remote_fetcher(request) if positional else self.remote_fetcher()
        if inspect.isawaitable(result):
            return await result
        return result

    async def _raw_sensor_summary(self) -> str:
        paused_tag = " 主动暂停" if self.proactive_paused else ""
        if self.backend_mode == "remote_node":
            if self.remote_fetcher is None:
                return f"B站冲浪(remote_node):未连接{paused_tag}"
            data = await self._call_remote({"action": "status"})
            if isinstance(data, dict):
                raw_summary = data.get("summary")
                if raw_summary:
                    clean_sub = sanitize_sensor_text(str(raw_summary), self.settings, max_tokens=60)
                    return f"B站冲浪(CN):{clean_sub}{paused_tag}"
                status_str = sanitize_sensor_text(
                    str(data.get("status", "就绪")), self.settings, max_tokens=20
                )
                watched = int(data.get("watched_count", 0) or 0)
                patrols = int(data.get("patrol_count", 0) or 0)
                return f"B站冲浪(CN):{status_str} 巡逻:{patrols} 已看:{watched}{paused_tag}"
            clean_val = sanitize_sensor_text(str(data or "就绪"), self.settings, max_tokens=60)
            return f"B站冲浪(CN):{clean_val}{paused_tag}"

        recent_count = 0
        watched_count = 0
        uncertain_count = 0
        last_run_status = ""
        if self.watcher is not None:
            try:
                recent = await self.watcher.recent_surfed(limit=4)
                recent_count = len(recent)
            except Exception:
                recent_count = 0
            try:
                st = await self.watcher.status()
                watched_count = int(st.get("watched_count", 0) or 0)
                uncertain_count = int(st.get("watch_history_counts", {}).get("uncertain", 0))
                runs = st.get("recent_runs") or []
                if runs and isinstance(runs[0], dict):
                    last_run_status = str(runs[0].get("status", ""))
            except Exception:
                watched_count = max(watched_count, recent_count)

        state = "待机"
        watcher_enabled = bool(getattr(getattr(self.watcher, "policy", None), "enabled", False))
        if self.bili is not None and getattr(self.bili, "blocked_until", 0.0) > time.monotonic():
            state = "冷却中"
        elif watcher_enabled or (
            self.settings is not None and getattr(self.settings, "bili_autonomous_enabled", False)
        ):
            state = "巡逻开启"
        elif self.settings is not None:
            if getattr(self.settings, "bilibili_enabled", False):
                state = "手动可看"
            else:
                state = "未启用"

        nt = (
            self.node_transport
            if self.node_transport is not None
            else getattr(self.bili, "node_transport", None)
        )
        if nt is None and self.watcher is not None:
            nt = getattr(getattr(self.watcher, "svc", None), "node_transport", None)
        delegate_enabled = (
            True
            if self.settings is None
            else bool(getattr(self.settings, "node_bili_delegate_enabled", True))
        )
        prefix = (
            "B站冲浪(CN专线)"
            if (nt is not None and nt.connected() and delegate_enabled)
            else "B站冲浪"
        )
        parts = [f"{prefix}:{state}", f"近期:{recent_count}", f"已看:{watched_count}"]
        if uncertain_count:
            parts.append(f"待核实:{uncertain_count}")
        if last_run_status:
            parts.append(f"上次:{last_run_status}")
        if self.proactive_paused:
            parts.append("主动暂停")
        return " ".join(parts)

    async def dispatch_goal(self, ticket: dict[str, Any]) -> GoalResult:
        if not self.enabled:
            return GoalResult(ok=False, module_id=self.module_id, reason="module_disabled")
        action_type = str(ticket.get("action_type", "")).strip()
        if self.proactive_paused and action_type != "status":
            return GoalResult(
                ok=False,
                module_id=self.module_id,
                summary="B站主动巡逻已因高专注锁定暂停",
                reason="proactive_paused",
            )
        if self.backend_mode == "remote_node":
            if self.remote_fetcher is None:
                return GoalResult(
                    ok=False,
                    module_id=self.module_id,
                    summary=await self.get_sensor_summary(),
                    reason="remote_fetcher_unconfigured",
                )
            res = await self._call_remote({"action": "dispatch", **ticket})
            if isinstance(res, dict):
                summary = sanitize_sensor_text(
                    str(res.get("summary", "")), self.settings, max_tokens=90
                )
                if not summary:
                    summary = await self.get_sensor_summary()
                reason = (
                    sanitize_sensor_text(str(res["reason"]), self.settings, max_tokens=20)
                    if res.get("reason") is not None
                    else None
                )
                return GoalResult(
                    ok=res.get("ok") is True,
                    module_id=self.module_id,
                    summary=summary,
                    artifacts={"backend_mode": "remote_node"},
                    reason=reason if isinstance(res.get("ok"), bool) else "bili_invalid_receipt",
                )
            return GoalResult(
                ok=False,
                module_id=self.module_id,
                reason="bili_invalid_receipt",
                summary="巡逻回执不完整",
                artifacts={"backend_mode": "remote_node"},
            )

        if action_type in {"patrol", "run_once"} and self.watcher is not None:
            slot = str(ticket["slot"])[:80] if ticket.get("slot") else None
            try:
                res = await self.watcher.run_once(slot=slot)
            except Rejected as exc:
                return GoalResult(
                    ok=False,
                    module_id=self.module_id,
                    summary=await self.get_sensor_summary(),
                    artifacts={"backend_mode": "local"},
                    reason=str(exc),
                )
            return GoalResult(
                ok=True,
                module_id=self.module_id,
                summary=await self.get_sensor_summary(),
                artifacts={
                    "backend_mode": "local",
                    "result": res if isinstance(res, dict) else {},
                },
            )
        return GoalResult(
            ok=True,
            module_id=self.module_id,
            summary=await self.get_sensor_summary(),
            artifacts={"backend_mode": "local", "action_type": action_type[:64]},
        )
