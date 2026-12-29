"""Extended Pydantic models for Meta Graph API responses."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from pydantic import AliasPath, BaseModel, ConfigDict, Field, model_validator


class GraphError(BaseModel):
    model_config = ConfigDict(extra="allow")

    message: str
    type: str = "GraphException"
    code: int = 0
    fbtrace_id: str = ""
    error_subcode: int | None = None
    error_user_title: str | None = None
    error_user_msg: str | None = None
    is_transient: bool | None = None
    error_data: dict[str, Any] | None = None


class GraphErrorResponse(BaseModel):
    error: GraphError


class FBModel(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True, frozen=True)


class FBProfile(FBModel):
    id: str | None = None
    name: str | None = None


class FBRef(FBModel):
    id: str


class FBShares(FBModel):
    count: int = Field(default=0, ge=0)


class FBCommentsSummary(FBModel):
    total_count: int = Field(default=0, ge=0)
    order: str | None = None
    can_comment: bool | None = None


class FBCommentsEdge(FBModel):
    summary: FBCommentsSummary = Field(default_factory=FBCommentsSummary)


class FBMediaImage(FBModel):
    src: str
    height: int | None = None
    width: int | None = None


class FBAttachmentMedia(FBModel):
    image: FBMediaImage | None = None
    source: str | None = None


class FBAttachment(FBModel):
    url: str | None = None
    title: str | None = None
    description: str | None = None
    type: str | None = None
    media_type: str | None = None
    media: FBAttachmentMedia | None = None
    subattachments: dict[str, Any] | None = None


class FBAttachmentsEdge(FBModel):
    data: list[FBAttachment] = Field(default_factory=list)


class FBCommentAttachmentTarget(FBModel):
    id: str | None = None
    url: str | None = None


class FBCommentAttachment(FBModel):
    media: FBAttachmentMedia | None = None
    target: FBCommentAttachmentTarget | None = None
    title: str | None = None
    type: str | None = None
    url: str | None = None


class FBReactionCounts(FBModel):
    like: int = Field(default=0, validation_alias=AliasPath("like", "summary", "total_count"))
    love: int = Field(default=0, validation_alias=AliasPath("love", "summary", "total_count"))
    care: int = Field(default=0, validation_alias=AliasPath("care", "summary", "total_count"))
    haha: int = Field(default=0, validation_alias=AliasPath("haha", "summary", "total_count"))
    wow: int = Field(default=0, validation_alias=AliasPath("wow", "summary", "total_count"))
    sad: int = Field(default=0, validation_alias=AliasPath("sad", "summary", "total_count"))
    angry: int = Field(default=0, validation_alias=AliasPath("angry", "summary", "total_count"))

    @property
    def total(self) -> int:
        return self.like + self.love + self.care + self.haha + self.wow + self.sad + self.angry

    def as_dict(self) -> dict[str, int]:
        return {
            "like": self.like, "love": self.love, "care": self.care,
            "haha": self.haha, "wow": self.wow, "sad": self.sad, "angry": self.angry,
        }


class FBPlace(FBModel):
    id: str | None = None
    name: str | None = None
    location: dict[str, Any] | None = None


class FBPost(FBModel):
    id: str
    created_time: datetime
    updated_time: datetime | None = None
    permalink_url: str | None = None
    full_picture: str | None = None
    message: str | None = None
    story: str | None = None
    status_type: str | None = None
    is_hidden: bool = False
    is_published: bool | None = None
    is_eligible_for_promotion: bool | None = None
    promotable_id: str | None = None
    place: FBPlace | None = None
    admin_creator: FBProfile | None = None
    call_to_action: dict[str, Any] | None = None
    message_tags: list[dict[str, Any]] = Field(default_factory=list)
    reactions: FBReactionCounts = Field(default_factory=FBReactionCounts)
    shares: FBShares = Field(default_factory=FBShares)
    comments: FBCommentsEdge = Field(default_factory=FBCommentsEdge)
    attachments: FBAttachmentsEdge | None = None

    @model_validator(mode="before")
    @classmethod
    def _populate_reactions(cls, data: Any) -> Any:
        if isinstance(data, dict) and "reactions" not in data:
            return {**data, "reactions": data}
        return data

    @property
    def share_count(self) -> int:
        return self.shares.count

    @property
    def comment_count(self) -> int:
        return self.comments.summary.total_count

    @property
    def reaction_total(self) -> int:
        return self.reactions.total

    @property
    def text(self) -> str | None:
        return self.message or self.story

    @property
    def media_type(self) -> str | None:
        if not self.attachments or not self.attachments.data:
            return None
        return self.attachments.data[0].media_type


class FBPostPage(BaseModel):
    data: list[FBPost]
    count: int
    has_more: bool = False
    next_cursor: str | None = None


class FBComment(FBModel):
    id: str
    created_time: datetime
    message: str = ""
    author: Annotated[FBProfile | None, Field(default=None, alias="from")] = None
    parent: FBRef | None = None
    like_count: int = Field(default=0, ge=0)
    comment_count: int = Field(default=0, ge=0)
    permalink_url: str | None = None
    is_hidden: bool = False
    is_private: bool = False
    user_likes: bool | None = None
    can_comment: bool | None = None
    can_hide: bool | None = None
    can_like: bool | None = None
    can_remove: bool | None = None
    can_reply_privately: bool | None = None
    message_tags: list[dict[str, Any]] = Field(default_factory=list)
    attachment: FBCommentAttachment | None = None
    reactions: FBReactionCounts = Field(default_factory=FBReactionCounts)
    replies: list[FBComment] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _populate_reactions(cls, data: Any) -> Any:
        if isinstance(data, dict) and "reactions" not in data:
            return {**data, "reactions": data}
        return data

    @property
    def parent_id(self) -> str | None:
        return self.parent.id if self.parent else None

    @property
    def is_reply(self) -> bool:
        return self.parent is not None


class FBCommentPage(BaseModel):
    data: list[FBComment]
    count: int
    has_more: bool = False
    next_cursor: str | None = None


class FBPage(FBModel):
    id: str
    name: str
    username: str | None = None
    about: str | None = None
    description: str | None = None
    mission: str | None = None
    company_overview: str | None = None
    founded: str | None = None
    products: str | None = None
    category: str | None = None
    fan_count: int | None = None
    followers_count: int | None = None
    talking_about_count: int | None = None
    were_here_count: int | None = None
    new_like_count: int | None = None
    overall_star_rating: float | None = None
    rating_count: int | None = None
    verification_status: str | None = None
    website: str | None = None
    emails: list[str] = Field(default_factory=list)
    phone: str | None = None
    single_line_address: str | None = None
    location: dict[str, Any] | None = None
    hours: dict[str, Any] | None = None
    link: str | None = None
    picture: dict[str, Any] | None = None
    cover: dict[str, Any] | None = None


class FBRating(FBModel):
    created_time: datetime | None = None
    recommendation_type: str | None = None
    rating: int | None = None
    review_text: str | None = None
    reviewer: FBProfile | None = None


FBComment.model_rebuild()
