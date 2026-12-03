import asyncio
import logging
import re
import time

import httpx

from hakimi_plugin_sdk.bili_common import (
    API_ORIGIN,
    BV_RE,
    BVID,
    BVID_RE,
    LIVE_API_ORIGIN,
    MID_RE,
    URL_RE,
    extract_bvid,
    extract_video_ref,
)
from hakimi_plugin_sdk.bili_http import (
    NODE_TRANSPORT_ERRORS,
    PUBLIC_DEFAULT_HEADERS,
    SPACE_FEED_PATH,
    VIEW_PATH,
    BiliPublicProtocolMixin,
    parse_public_video_fields,
    parse_space_updates_raw,
)

from ..config import Settings
from ..http_json import bounded_json
from ..models import Video
from ..security import Rejected

__all__ = [
    "API_ORIGIN",
    "BVID",
    "BVID_RE",
    "BV_RE",
    "LIVE_API_ORIGIN",
    "MID_RE",
    "NODE_TRANSPORT_ERRORS",
    "URL_RE",
    "Bilibili",
    "Video",
    "bounded_json",
    "extract_bvid",
    "extract_video_ref",
]

_VIDEO_KEYS = ("bvid", "mid", "title", "description", "author", "published_at")


class Bilibili(BiliPublicProtocolMixin):
    """Anonymous, read-only public metadata. No cookies, login, media or comment fetching."""

    _error_cls = Rejected
    _rpc_error_types = (Rejected,)
    _transport_errors = NODE_TRANSPORT_ERRORS

    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient,
        runtime=None,
        node_transport=None,
    ):
        self.s, self.http = settings, client
        self.runtime = runtime
        self.module_enabled = lambda: True
        self.node_transport = node_transport
        self.lock = asyncio.Lock()
        self.last_request = 0.0
        self.blocked_until = 0.0
        self.cache: dict[str, tuple[float, dict]] = {}

    def _public_logger(self) -> logging.Logger:
        return logging.getLogger("hakimi")

    def _public_short_headers(self) -> dict[str, str]:
        return {
            "User-Agent": PUBLIC_DEFAULT_HEADERS["User-Agent"],
            "Accept-Language": PUBLIC_DEFAULT_HEADERS["Accept-Language"],
            "Sec-Ch-Ua": PUBLIC_DEFAULT_HEADERS["Sec-Ch-Ua"],
            "Sec-Ch-Ua-Mobile": PUBLIC_DEFAULT_HEADERS["Sec-Ch-Ua-Mobile"],
            "Sec-Ch-Ua-Platform": PUBLIC_DEFAULT_HEADERS["Sec-Ch-Ua-Platform"],
        }

    def _is_module_enabled(self) -> bool:
        return bool(self.module_enabled())

    def _is_bilibili_enabled(self) -> bool:
        return bool(self.s.bilibili_enabled)

    def _can_delegate(self) -> bool:
        return bool(
            self.node_transport is not None
            and self.node_transport.connected()
            and getattr(self.s, "node_bili_delegate_enabled", True)
        )

    def _fallback_local(self) -> bool:
        return bool(getattr(self.s, "node_bili_fallback_local", True))

    async def _node_call(self, action: str, params: dict) -> object:
        return await self.node_transport.call(action, params)

    async def _fetch_json(self, method: str, url: str, **kwargs) -> dict:
        return await bounded_json(self.http, method, url, **kwargs)

    async def _pace_locked(self) -> None:
        delay = self.s.bilibili_min_interval_seconds - (time.monotonic() - self.last_request)
        if delay > 0:
            await asyncio.sleep(delay)
        if not self.module_enabled():
            raise Rejected("module_disabled")
        self.last_request = time.monotonic()

    async def _on_public_result(self, cache_key: str, risk_412: bool) -> None:
        if self.runtime and cache_key.startswith(("up:", "live:")):
            await self.runtime.provider_result("bilibili_412", risk_412)

    async def video(self, bvid: str) -> Video:
        if not BVID_RE.fullmatch(bvid):
            raise Rejected("invalid_bvid")
        data = await self._get(VIEW_PATH, {"bvid": bvid}, bvid, 600)
        fields = parse_public_video_fields(
            bvid, data, error_cls=Rejected, require_pubdate=True, strict_str_fields=True
        )
        try:
            return Video(**{k: fields[k] for k in _VIDEO_KEYS})
        except (KeyError, TypeError, ValueError):
            raise Rejected("bilibili_schema_changed") from None

    async def resolve_short(self, url: str) -> str:
        """Read only b23's redirect header. Never follow it, even to a Bilibili host."""
        if not self.module_enabled():
            raise Rejected("module_disabled")
        if not self.s.bilibili_enabled or not re.fullmatch(
            r"https://b23\.tv/[A-Za-z0-9]{1,32}", url
        ):
            raise Rejected("invalid_bilibili_short_link")
        return await self._resolve_short_locked(url, allow_delegate=self._can_delegate())

    async def updates(self, mid: str) -> list[Video]:
        if not MID_RE.fullmatch(mid):
            raise Rejected("invalid_mid")
        data = await self._get(SPACE_FEED_PATH, {"host_mid": mid}, "up:" + mid, 600)
        rows = parse_space_updates_raw(mid, data, error_cls=Rejected, strict_str_fields=True)
        try:
            return [Video(**{k: row[k] for k in _VIDEO_KEYS}) for row in rows]
        except (KeyError, TypeError, ValueError):
            raise Rejected("bilibili_schema_changed") from None
