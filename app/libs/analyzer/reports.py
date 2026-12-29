"""Aggregate rich comment intelligence reports (issues, sentiment, urgency, churn, language, trends)."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from typing import Any, Sequence


def build_comment_report(
    comments: Sequence[Any],
    analyses_by_id: dict[str, Any],
    preset_categories: list[str] | None = None,
) -> dict[str, Any]:
    """Build a comprehensive report from FacebookComment ORM objects and CommentAnalysis records."""
    issue_counts: Counter[str] = Counter({k: 0 for k in (preset_categories or [])})
    sentiment_counts: Counter[str] = Counter({"positive": 0, "neutral": 0, "negative": 0})
    urgency_counts: Counter[str] = Counter({"routine": 0, "elevated": 0, "urgent": 0})
    language_counts: Counter[str] = Counter()
    intent_counts: Counter[str] = Counter()
    keyword_counts: Counter[str] = Counter()
    aspect_counts: Counter[str] = Counter()
    hourly_counts: Counter[int] = Counter()
    daily_buckets: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"date": "", "total": 0, "positive": 0, "neutral": 0, "negative": 0, "urgent": 0}
    )

    spam_ids: list[str] = []
    no_message_ids: list[str] = []
    priority_ids: list[str] = []
    sentiment_scores: list[float] = []
    churn_scores: list[float] = []
    classified = 0
    actionable = 0

    for c in comments:
        cid = c.comment_id
        msg = (c.message or "").strip()
        created: datetime | None = getattr(c, "created_time", None)
        if created:
            hourly_counts[created.hour] += 1
            day_key = created.strftime("%Y-%m-%d")
            daily_buckets[day_key]["date"] = day_key
            daily_buckets[day_key]["total"] += 1

        if not msg:
            no_message_ids.append(cid)
            continue

        a = analyses_by_id.get(cid)
        if not a:
            continue

        if a.is_spam:
            spam_ids.append(cid)
            intent_counts["spam"] += 1
            continue

        classified += 1
        issue_counts[a.issue_category] += 1
        sentiment_counts[a.sentiment] += 1
        urgency_counts[a.urgency] += 1
        language_counts[a.language] += 1
        intent_counts[a.intent] += 1
        sentiment_scores.append(float(a.sentiment_score))
        churn_scores.append(float(a.churn_risk))

        if a.is_priority:
            priority_ids.append(cid)
        if a.is_actionable:
            actionable += 1

        for kw in a.keywords_json or []:
            keyword_counts[kw] += 1
        for asp in a.aspects_json or []:
            if isinstance(asp, dict) and asp.get("aspect"):
                aspect_counts[asp["aspect"]] += 1

        if created:
            day_key = created.strftime("%Y-%m-%d")
            if a.sentiment in ("positive", "neutral", "negative"):
                daily_buckets[day_key][a.sentiment] += 1
            if a.urgency == "urgent":
                daily_buckets[day_key]["urgent"] += 1

    trends = [daily_buckets[k] for k in sorted(daily_buckets.keys())]
    peak_hour = hourly_counts.most_common(1)[0][0] if hourly_counts else None

    return {
        "total_customer_threads": len(comments),
        "classified_customer_threads": classified,
        "actionable_count": actionable,
        "issues": dict(issue_counts.most_common()),
        "sentiment": dict(sentiment_counts),
        "urgency": dict(urgency_counts),
        "languages": dict(language_counts),
        "intents": dict(intent_counts),
        "avg_sentiment_score": round(sum(sentiment_scores) / len(sentiment_scores), 3) if sentiment_scores else 0.5,
        "avg_churn_risk": round(sum(churn_scores) / len(churn_scores), 3) if churn_scores else 0.0,
        "priority": {"count": len(priority_ids), "comment_ids": priority_ids},
        "spam": {"count": len(spam_ids), "comment_ids": spam_ids},
        "no_message": {"count": len(no_message_ids), "comment_ids": no_message_ids},
        "top_keywords": [{"keyword": k, "count": v} for k, v in keyword_counts.most_common(15)],
        "top_aspects": [{"aspect": k, "count": v} for k, v in aspect_counts.most_common(10)],
        "peak_hour_utc": peak_hour,
        "hourly_distribution": [{"hour": h, "count": hourly_counts.get(h, 0)} for h in range(24)],
        "daily_trends": trends,
    }
