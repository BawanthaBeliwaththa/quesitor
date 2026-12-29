"""Extended Meta Graph API client with graceful optional-field fallback,
Page Ratings, Insights, Post/Comment/Reply retrieval, and Moderation actions.
"""

from __future__ import annotations

import time as _time
from datetime import date, datetime, time, timedelta, timezone
from typing import Any, Literal, Self

import requests
from pydantic import ValidationError

from app.libs.facebook.exceptions import (
    ConfigurationError,
    ExpiredAccessToken,
    FacebookAPIError,
    InvalidAccessToken,
    InvalidRequestError,
    InvalidResponse,
    NetworkError,
    PermissionDeniedError,
    RateLimitError,
)
from app.libs.facebook.models import (
    FBComment,
    FBCommentPage,
    FBPage,
    FBPost,
    FBPostPage,
    FBRating,
    GraphError,
    GraphErrorResponse,
)

CommentOrder = Literal["chronological", "reverse_chronological"]


class GraphClient:
    """Standalone Meta Graph API v27.0 client."""

    CORE_POST_FIELDS = [
        "id", "message", "story", "permalink_url", "created_time",
        "full_picture", "shares", "is_hidden", "admin_creator",
        "attachments{url,title,description,media,media_type,type}",
        "comments.limit(0).summary(true)",
        "reactions.type(LIKE).limit(0).summary(true).as(like)",
        "reactions.type(LOVE).limit(0).summary(true).as(love)",
        "reactions.type(CARE).limit(0).summary(true).as(care)",
        "reactions.type(HAHA).limit(0).summary(true).as(haha)",
        "reactions.type(WOW).limit(0).summary(true).as(wow)",
        "reactions.type(SAD).limit(0).summary(true).as(sad)",
        "reactions.type(ANGRY).limit(0).summary(true).as(angry)",
    ]
    EXTRA_POST_FIELDS = [
        "updated_time", "status_type", "place", "is_published",
        "is_eligible_for_promotion", "promotable_id", "call_to_action", "message_tags",
    ]

    CORE_COMMENT_FIELDS = [
        "id", "message", "created_time", "attachment", "from", "parent{id}",
        "like_count", "comment_count", "permalink_url", "is_hidden",
        "reactions.type(LIKE).limit(0).summary(true).as(like)",
        "reactions.type(LOVE).limit(0).summary(true).as(love)",
        "reactions.type(CARE).limit(0).summary(true).as(care)",
        "reactions.type(HAHA).limit(0).summary(true).as(haha)",
        "reactions.type(WOW).limit(0).summary(true).as(wow)",
        "reactions.type(SAD).limit(0).summary(true).as(sad)",
        "reactions.type(ANGRY).limit(0).summary(true).as(angry)",
    ]
    EXTRA_COMMENT_FIELDS = [
        "message_tags", "user_likes", "can_comment", "can_hide",
        "can_like", "can_remove", "can_reply_privately", "is_private",
    ]

    CORE_PAGE_FIELDS = ["id", "name", "about", "category", "fan_count", "followers_count", "link"]
    EXTRA_PAGE_FIELDS = [
        "username", "description", "mission", "company_overview", "founded", "products",
        "talking_about_count", "were_here_count", "overall_star_rating", "rating_count",
        "verification_status", "website", "emails", "phone", "single_line_address",
        "location", "hours", "picture{url}", "cover{source}",
    ]

    POST_INSIGHT_METRICS = [
        "post_impressions", "post_impressions_unique",
        "post_engaged_users", "post_clicks", "post_reactions_by_type_total",
    ]
    PAGE_INSIGHT_METRICS = [
        "page_impressions", "page_impressions_unique",
        "page_post_engagements", "page_fans", "page_daily_follows_unique",
        "page_views_total",
    ]

    def __init__(
        self,
        token: str,
        page_id: str,
        base_url: str = "https://graph.facebook.com/v27.0",
        pagination_size: int = 50,
        timeout: tuple[float, float] = (5.0, 30.0),
    ) -> None:
        if not token or not token.strip():
            raise ConfigurationError("FB_PAGE_ACCESS_TOKEN is not configured.")
        if not page_id or not page_id.strip():
            raise ConfigurationError("FB_PAGE_ID is not configured.")
        self.token = token.strip()
        self.page_id = page_id.strip()
        self.base_url = base_url.rstrip("/")
        self.pagination_size = max(1, min(100, int(pagination_size)))
        self.timeout = timeout
        self.session = requests.Session()

    def close(self) -> None:
        self.session.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    # ── Low-level HTTP + Error Mapping ───────────────────────────────────────

    def _raise_api_error(self, payload: dict[str, Any], status_code: int) -> None:
        try:
            err = GraphErrorResponse.model_validate(payload).error
        except ValidationError:
            err = GraphError(
                message=str(payload.get("error", payload)),
                code=status_code,
            )
        if err.code == 190:
            if err.error_subcode == 463:
                raise ExpiredAccessToken(err, status_code)
            raise InvalidAccessToken(err, status_code)
        if err.code in (10,) or 200 <= err.code <= 299:
            raise PermissionDeniedError(err, status_code)
        if err.code in (4, 17, 32, 613):
            raise RateLimitError(err, status_code)
        if err.code == 100:
            raise InvalidRequestError(err, status_code)
        raise FacebookAPIError(err, status_code)

    def _request(
        self,
        method: str,
        path_or_url: str,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        retries: int = 2,
    ) -> dict[str, Any]:
        url = path_or_url if path_or_url.startswith("http") else f"{self.base_url}/{path_or_url.lstrip('/')}"
        req_params = dict(params or {})
        if not path_or_url.startswith("http"):
            req_params.setdefault("access_token", self.token)

        last_exc: Exception | None = None
        for attempt in range(retries + 1):
            try:
                resp = self.session.request(
                    method=method,
                    url=url,
                    params=req_params if method == "GET" or not data else req_params,
                    data=data,
                    timeout=self.timeout,
                )
            except requests.RequestException as exc:
                last_exc = exc
                if attempt < retries:
                    _time.sleep(0.5 * (2 ** attempt))
                    continue
                raise NetworkError(f"Graph API request failed: {exc}") from exc

            try:
                payload = resp.json()
            except ValueError as exc:
                raise InvalidResponse(
                    f"Non-JSON response from Meta Graph API (status {resp.status_code}).",
                    status_code=resp.status_code,
                ) from exc

            if not isinstance(payload, dict):
                raise InvalidResponse("Graph API returned non-object JSON payload.", status_code=resp.status_code)

            if "error" in payload:
                try:
                    self._raise_api_error(payload, resp.status_code)
                except RateLimitError:
                    if attempt < retries:
                        _time.sleep(1.5 * (2 ** attempt))
                        continue
                    raise
            return payload

        raise NetworkError(f"Graph API request exhausted retries: {last_exc}")

    def _get_with_field_fallback(
        self,
        path: str,
        core_fields: list[str],
        extra_fields: list[str],
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Try full extended fields first; fall back to core fields if Meta rejects an optional field."""
        p_full = {**(params or {}), "fields": ",".join(core_fields + extra_fields)}
        try:
            return self._request("GET", path, params=p_full)
        except (InvalidRequestError, PermissionDeniedError):
            p_core = {**(params or {}), "fields": ",".join(core_fields)}
            return self._request("GET", path, params=p_core)

    @staticmethod
    def _date_to_utc_ts(d: date | None, end_of_day: bool = False) -> int | None:
        if d is None:
            return None
        t = time(23, 59, 59) if end_of_day else time(0, 0, 0)
        dt = datetime.combine(d, t, tzinfo=timezone.utc)
        if end_of_day:
            dt = dt + timedelta(seconds=1)
        return int(dt.timestamp())

    # ── Page endpoints ───────────────────────────────────────────────────────

    def get_page(self) -> FBPage:
        raw = self._get_with_field_fallback(self.page_id, self.CORE_PAGE_FIELDS, self.EXTRA_PAGE_FIELDS)
        return FBPage.model_validate(raw)

    def get_page_ratings(self, limit: int = 50) -> list[FBRating]:
        """Fetch Page ratings/reviews if permitted; returns [] gracefully if unavailable."""
        try:
            raw = self._request(
                "GET",
                f"{self.page_id}/ratings",
                params={"fields": "created_time,recommendation_type,rating,review_text,reviewer{id,name}", "limit": limit},
            )
            return [FBRating.model_validate(r) for r in raw.get("data", [])]
        except FacebookAPIError:
            return []

    def get_page_insights(self, metrics: list[str] | None = None, period: str = "day") -> dict[str, Any]:
        """Fetch Page insights if read_insights permission is granted; returns {} gracefully otherwise."""
        selected = metrics or self.PAGE_INSIGHT_METRICS
        try:
            raw = self._request(
                "GET",
                f"{self.page_id}/insights",
                params={"metric": ",".join(selected), "period": period},
            )
            out: dict[str, Any] = {}
            for item in raw.get("data", []):
                name = item.get("name")
                values = item.get("values") or []
                if name and values:
                    out[name] = {
                        "title": item.get("title"),
                        "period": item.get("period"),
                        "latest": values[-1].get("value"),
                        "values": values[-14:],
                    }
            return out
        except FacebookAPIError:
            return {}

    # ── Post endpoints ───────────────────────────────────────────────────────

    def get_post(self, post_id: str) -> FBPost:
        raw = self._get_with_field_fallback(post_id, self.CORE_POST_FIELDS, self.EXTRA_POST_FIELDS)
        return FBPost.model_validate(raw)

    def get_post_insights(self, post_id: str, metrics: list[str] | None = None) -> dict[str, Any]:
        """Fetch post-level insights (reach, impressions, clicks) if available."""
        selected = metrics or self.POST_INSIGHT_METRICS
        try:
            raw = self._request(
                "GET",
                f"{post_id}/insights",
                params={"metric": ",".join(selected)},
            )
            out: dict[str, Any] = {}
            for item in raw.get("data", []):
                name = item.get("name")
                vals = item.get("values") or []
                if name and vals:
                    out[name] = vals[0].get("value")
            return out
        except FacebookAPIError:
            return {}

    def get_posts_page(
        self,
        since: date | None = None,
        until: date | None = None,
        pagination_size: int | None = None,
        after: str | None = None,
        get_all: bool = False,
        max_results: int | None = None,
    ) -> FBPostPage:
        limit = max(1, min(100, pagination_size or self.pagination_size))
        params: dict[str, Any] = {"limit": limit}
        if (ts := self._date_to_utc_ts(since)) is not None:
            params["since"] = ts
        if (tu := self._date_to_utc_ts(until, end_of_day=True)) is not None:
            params["until"] = tu
        if after and not get_all:
            params["after"] = after

        items: list[FBPost] = []
        raw = self._get_with_field_fallback(f"{self.page_id}/posts", self.CORE_POST_FIELDS, self.EXTRA_POST_FIELDS, params)
        while True:
            for row in raw.get("data", []):
                items.append(FBPost.model_validate(row))
                if max_results and len(items) >= max_results:
                    return FBPostPage(data=items[:max_results], count=max_results, has_more=True, next_cursor=None)
            paging = raw.get("paging") or {}
            next_url = paging.get("next")
            next_cursor = (paging.get("cursors") or {}).get("after")
            if not get_all or not next_url:
                return FBPostPage(data=items, count=len(items), has_more=bool(next_url), next_cursor=next_cursor)
            raw = self._request("GET", next_url)

    # ── Comment & Reply endpoints ────────────────────────────────────────────

    def get_comment(self, comment_id: str) -> FBComment:
        raw = self._get_with_field_fallback(comment_id, self.CORE_COMMENT_FIELDS, self.EXTRA_COMMENT_FIELDS)
        return FBComment.model_validate(raw)

    def get_comments_page(
        self,
        object_id: str,
        since: date | None = None,
        until: date | None = None,
        order: CommentOrder = "chronological",
        pagination_size: int | None = None,
        after: str | None = None,
        get_all: bool = False,
        max_results: int | None = None,
        include_stream: bool = False,
    ) -> FBCommentPage:
        limit = max(1, min(100, pagination_size or self.pagination_size))
        params: dict[str, Any] = {
            "limit": limit,
            "order": order,
            "filter": "stream" if include_stream else "toplevel",
        }
        if (ts := self._date_to_utc_ts(since)) is not None:
            params["since"] = ts
        if (tu := self._date_to_utc_ts(until, end_of_day=True)) is not None:
            params["until"] = tu
        if after and not get_all:
            params["after"] = after

        items: list[FBComment] = []
        raw = self._get_with_field_fallback(f"{object_id}/comments", self.CORE_COMMENT_FIELDS, self.EXTRA_COMMENT_FIELDS, params)
        while True:
            for row in raw.get("data", []):
                items.append(FBComment.model_validate(row))
                if max_results and len(items) >= max_results:
                    return FBCommentPage(data=items[:max_results], count=max_results, has_more=True, next_cursor=None)
            paging = raw.get("paging") or {}
            next_url = paging.get("next")
            next_cursor = (paging.get("cursors") or {}).get("after")
            if not get_all or not next_url:
                return FBCommentPage(data=items, count=len(items), has_more=bool(next_url), next_cursor=next_cursor)
            raw = self._request("GET", next_url)

    def get_comment_threads(
        self,
        post_id: str,
        include_replies: Literal["none", "flat", "nested"] = "nested",
        max_threads: int | None = None,
        order: CommentOrder = "chronological",
        pagination_size: int | None = None,
    ) -> list[FBComment]:
        if include_replies == "flat":
            return self.get_comments_page(
                post_id, order=order, pagination_size=pagination_size, get_all=True, include_stream=True
            ).data

        top = self.get_comments_page(
            post_id,
            order=order,
            pagination_size=pagination_size,
            get_all=True,
            max_results=max_threads,
            include_stream=False,
        ).data
        if include_replies == "none":
            return top

        nested: list[FBComment] = []
        for c in top:
            if c.comment_count > 0:
                reps = self.get_comments_page(
                    c.id, order=order, pagination_size=pagination_size, get_all=True, include_stream=False
                ).data
                nested.append(c.model_copy(update={"replies": reps}))
            else:
                nested.append(c)
        return nested

    # ── Mutations ────────────────────────────────────────────────────────────

    def create_reply(self, comment_id: str, message: str) -> dict[str, Any]:
        return self._request("POST", f"{comment_id}/comments", data={"message": message, "access_token": self.token})

    def delete_comment(self, comment_id: str) -> dict[str, Any]:
        return self._request("DELETE", comment_id, params={"access_token": self.token})

    def set_comment_hidden(self, comment_id: str, hidden: bool = True) -> dict[str, Any]:
        return self._request(
            "POST",
            comment_id,
            data={"is_hidden": "true" if hidden else "false", "access_token": self.token},
        )
