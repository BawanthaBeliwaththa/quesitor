"""Unified multi-backend Comment Analyzer.

Backends:
  - heuristic        : Always available, zero external deps. Detects EN / Sinhala / Tamil / Singlish,
                       sentiment (0–1 score), intent, preset issue category, urgency, churn risk,
                       priority care desk routing, spam, aspects, keywords, actionability & reply draft.
  - ollama_typesafe  : Uses TypeSafe SDK against Ollama (e.g. tev1:0.8b) when installed & reachable.
  - openai           : Uses OpenAI-compatible JSON completions when OPENAI_API_KEY is configured.
  - auto             : Picks ollama_typesafe -> openai -> heuristic cleanly without failing.
"""

from __future__ import annotations

import json
import re
from typing import Any

from app.core.config import settings
from app.libs.analyzer.presets import BUILTIN_PRESETS, PresetDefinition

# Unicode script blocks
_SINHALA_RE = re.compile(r"[\u0D80-\u0DFF]")
_TAMIL_RE = re.compile(r"[\u0B80-\u0BFF]")
_LATIN_RE = re.compile(r"[A-Za-z]")
_URL_RE = re.compile(r"https?://\S+|www\.\S+|t\.me/\S+|wa\.me/\S+", re.I)
_WORD_RE = re.compile(r"[A-Za-z\u0D80-\u0DFF\u0B80-\u0BFF0-9']+")

_SINGLISH_MARKERS = {
    "machan", "mchn", "aiyo", "ane", "mokada", "kawada", "wenna", "wena", "naha", "na",
    "ne", "eka", "meka", "mage", "oyage", "apita", "hari", "goda", "hodai", "hoda",
    "naraka", "salli", "kapila", "thama", "thawama", "kiyala", "danna", "karanna",
    "puluwan", "be", "baha", "dan", "wada", "weda", "epa", "eth", "nam", "mata", "oya",
    "nathi", "neda", "kohomada", "koho", "lankawe", "lankawa", "subha", "sthuthi", "istuthi",
    "badu", "patta", "superb", "aiye", "malli", "akke", "nangi", "wadak",
}

_STOPWORDS = {
    "the", "and", "for", "that", "this", "with", "you", "your", "are", "was", "were",
    "have", "has", "had", "not", "but", "from", "they", "them", "our", "out", "all",
    "can", "will", "just", "about", "what", "when", "where", "who", "how", "why",
    "been", "very", "too", "also", "more", "some", "any", "into", "than", "then",
    "there", "here", "one", "get", "got", "its", "him", "her", "she", "his", "still",
    "please", "plz", "pls", "bro", "sir", "mam", "guys", "only", "much", "even",
}

_POS_WORDS = {
    "good", "great", "awesome", "amazing", "excellent", "love", "loved", "best", "nice",
    "thank", "thanks", "thankyou", "appreciate", "happy", "satisfied", "fast", "super",
    "superb", "smooth", "helpful", "friendly", "perfect", "brilliant", "fantastic", "cool",
    "hodai", "hoda", "patta", "sthuthi", "istuthi", "wonderful", "consistent", "reliable",
    "recommended", "recommend", "well done", "good job", "kudos", "resolved", "fixed",
}

_NEG_WORDS = {
    "bad", "worst", "terrible", "horrible", "awful", "garbage", "trash", "rubbish", "scam",
    "cheat", "fraud", "useless", "pathetic", "slow", "broken", "failed", "fail", "error",
    "crash", "problem", "issue", "complaint", "angry", "frustrated", "disappointed", "hate",
    "sucks", "poor", "expensive", "overcharged", "deducted", "missing", "delay", "delayed",
    "late", "stuck", "down", "outage", "dead", "drop", "dropping", "dropped", "blocked",
    "naraka", "wadak naha", "aiyo", "wada na", "weda ne", "salli kapila", "unacceptable",
    "disgusting", "stupid", "ridiculous", "looting", "stolen", "theft", "fake", "liar",
    "never", "no response", "no reply", "ignored", "waiting", "cant", "cannot", "unable",
}

_CHURN_PHRASES = [
    "switching to", "switch to", "moving to", "move to", "cancel", "canceling", "cancelling",
    "disconnect", "close my account", "unsubscribe", "port out", "porting", "dialog",
    "airtel", "hutch", "never again", "goodbye", "leaving", "done with", "change provider",
    "change network", "throw away", "throwing away", "quit", "going to leave", "bye bye",
]

_URGENT_PHRASES = [
    "urgent", "emergency", "asap", "immediately", "critical", "bank otp", "banking otp",
    "otp not", "fraud", "hacked", "stolen", "unauthorized", "unauthorised", "no service",
    "total outage", "complete loss", "business down", "work affected", "money deducted",
    "double charged", "cannot receive otp", "account locked", "sim blocked", "days now",
    "since yesterday", "whole week", "3 days", "4 days", "5 days", "for a week",
]

_SPAM_PATTERNS = [
    re.compile(r"\b(crypto|bitcoin|btc|forex|binary option|trading signal|passive income)\b", re.I),
    re.compile(r"\b(earn \$?\d+|make money fast|work from home.*\d+|guaranteed profit|dm for promo)\b", re.I),
    re.compile(r"\b(free giveaway|claim your prize|congratulations you won|click here to win|18\+|casino|betting)\b", re.I),
    re.compile(r"\b(whatsapp me|contact on telegram|inbox me for loan|followers cheap|buy likes)\b", re.I),
    re.compile(r"(t\.me/|bit\.ly/|tinyurl\.com/)", re.I),
]

_SUGGESTION_MARKERS = [
    "please add", "you should", "should introduce", "would be great", "suggestion",
    "suggest", "recommend adding", "hope you", "please improve", "please consider",
    "need an option", "wish there was", "better if", "feature request",
]

_QUESTION_MARKERS = [
    "how ", "what ", "when ", "where ", "who ", "which ", "price?", "cost?", "how much",
    "is there", "are there", "can i", "do you", "does ", "available?", "kohomada", "kiyada",
]


def detect_language(text: str) -> str:
    has_si = bool(_SINHALA_RE.search(text))
    has_ta = bool(_TAMIL_RE.search(text))
    has_en = bool(_LATIN_RE.search(text))
    scripts = sum([has_si, has_ta, has_en])
    if scripts >= 2:
        return "mixed"
    if has_si:
        return "si"
    if has_ta:
        return "ta"
    tokens = {t.lower() for t in _WORD_RE.findall(text)}
    singlish_hits = len(tokens & _SINGLISH_MARKERS)
    if singlish_hits >= 2 or (singlish_hits == 1 and len(tokens) <= 6):
        return "mixed"
    return "en"


def _extract_keywords(text: str, limit: int = 8) -> list[str]:
    counts: dict[str, int] = {}
    for tok in _WORD_RE.findall(text.lower()):
        if len(tok) < 3 or tok in _STOPWORDS or tok.isdigit():
            continue
        counts[tok] = counts.get(tok, 0) + 1
    ranked = sorted(counts.items(), key=lambda x: (-x[1], -len(x[0]), x[0]))
    return [w for w, _ in ranked[:limit]]


def _is_spam(text: str) -> bool:
    stripped = text.strip()
    if len(stripped) <= 2 and not any(ch.isalpha() for ch in stripped):
        return False
    if any(p.search(stripped) for p in _SPAM_PATTERNS):
        return True
    # Excess URLs with promo words
    urls = _URL_RE.findall(stripped)
    if len(urls) >= 2 and any(k in stripped.lower() for k in ("earn", "free", "bonus", "win", "join", "click")):
        return True
    return False


class CommentAnalyzer:
    """Unified comment intelligence engine."""

    def __init__(
        self,
        preset: PresetDefinition | None = None,
        backend: str | None = None,
        churn_threshold: float | None = None,
        ollama_model: str | None = None,
        ollama_base_url: str | None = None,
        ollama_api_key: str | None = None,
        timeout: float | None = None,
    ) -> None:
        self.preset = preset or BUILTIN_PRESETS.get(settings.ANALYZER_DEFAULT_PRESET, BUILTIN_PRESETS["telecom"])
        self.backend = (backend or settings.ANALYZER_BACKEND or "auto").lower()
        self.churn_threshold = churn_threshold if churn_threshold is not None else self.preset.churn_threshold
        self.ollama_model = ollama_model or settings.COMMENT_ANALYZER_MODEL
        self.ollama_base_url = ollama_base_url or settings.COMMENT_ANALYZER_BASE_URL
        self.ollama_api_key = ollama_api_key or settings.COMMENT_ANALYZER_API_KEY
        self.timeout = timeout or settings.COMMENT_ANALYZER_TIMEOUT

    def _empty_result(self, text: str) -> dict[str, Any]:
        return {
            "language": "en",
            "sentiment": "neutral",
            "sentiment_score": 0.5,
            "intent": "other",
            "issue_category": "other",
            "urgency": "routine",
            "churn_risk": 0.0,
            "is_priority": False,
            "is_spam": False,
            "is_actionable": False,
            "is_no_message": True,
            "aspects": [],
            "keywords": [],
            "suggested_reply": "",
            "backend_used": "none",
            "model_version": "empty-message",
            "preset_key": self.preset.key,
        }

    def _heuristic_analyze(self, text: str, post_context: str = "") -> dict[str, Any]:
        clean = (text or "").strip()
        if not clean:
            return self._empty_result(text)

        lower = clean.lower()
        language = detect_language(clean)
        keywords = _extract_keywords(clean)
        spam = _is_spam(clean)

        if spam:
            return {
                "language": language,
                "sentiment": "neutral",
                "sentiment_score": 0.5,
                "intent": "spam",
                "issue_category": "other",
                "urgency": "routine",
                "churn_risk": 0.0,
                "is_priority": False,
                "is_spam": True,
                "is_actionable": False,
                "is_no_message": False,
                "aspects": [],
                "keywords": keywords,
                "suggested_reply": "",
                "backend_used": "heuristic",
                "model_version": f"heuristic-1.1:{self.preset.key}",
                "preset_key": self.preset.key,
            }

        # Category / aspects scoring from preset keywords
        cat_scores: dict[str, int] = {}
        for cat, kws in self.preset.keywords.items():
            hits = sum(1 for kw in kws if kw.lower() in lower)
            if hits:
                cat_scores[cat] = hits
        issue_category = max(cat_scores, key=cat_scores.get) if cat_scores else "other"

        # Sentiment scoring (0.0 very negative -> 1.0 very positive)
        words = set(_WORD_RE.findall(lower))
        pos_hits = len(words & _POS_WORDS) + sum(1 for p in ("well done", "good job", "thank you") if p in lower)
        neg_hits = len(words & _NEG_WORDS) + sum(1 for p in ("not working", "no response", "no reply", "wadak naha", "wada na", "weda ne", "salli kapila") if p in lower)

        # Negation flip (e.g., "not good")
        if any(neg_p in lower for neg_p in ("not good", "not happy", "not fast", "not helpful", "no good", "never fixed")):
            neg_hits += 2
            pos_hits = max(0, pos_hits - 1)

        raw_delta = pos_hits - neg_hits
        if "!" in clean and neg_hits > pos_hits:
            raw_delta -= 0.5
        if "?" in clean and neg_hits > 0:
            raw_delta -= 0.25

        score = max(0.0, min(1.0, 0.5 + raw_delta * 0.14))
        if score <= 0.38:
            sentiment = "negative"
        elif score >= 0.62:
            sentiment = "positive"
        else:
            sentiment = "neutral"

        # Churn risk estimation (0.0 -> 1.0)
        churn_hits = sum(1 for p in _CHURN_PHRASES if p in lower)
        churn_risk = 0.0
        if churn_hits:
            churn_risk = min(1.0, 0.55 + churn_hits * 0.18 + (0.15 if sentiment == "negative" else 0.0))
        elif sentiment == "negative":
            churn_risk = min(0.55, 0.22 + neg_hits * 0.08 + (0.1 if issue_category != "other" else 0.0))
        churn_risk = round(churn_risk, 2)

        # Urgency
        urgent_hits = sum(1 for p in _URGENT_PHRASES if p in lower)
        if urgent_hits > 0 or churn_risk >= 0.75:
            urgency = "urgent"
        elif sentiment == "negative" and (neg_hits >= 2 or issue_category in ("billing", "sms", "coverage", "bug", "delivery")):
            urgency = "elevated"
        else:
            urgency = "routine"

        # Intent
        if any(m in lower for m in _SUGGESTION_MARKERS):
            intent = "suggestion"
        elif sentiment == "negative" or neg_hits >= 2 or churn_hits > 0:
            intent = "complaint"
        elif "?" in clean or any(lower.startswith(m) or f" {m}" in lower for m in _QUESTION_MARKERS):
            intent = "question"
        elif sentiment == "positive":
            intent = "praise"
        else:
            intent = "other"

        aspects = [
            {"aspect": cat, "sentiment": sentiment, "score": round(score, 2), "hits": cnt}
            for cat, cnt in sorted(cat_scores.items(), key=lambda x: x[1], reverse=True)[:4]
        ]

        is_priority = (sentiment == "negative" and churn_risk >= self.churn_threshold) or (
            urgency == "urgent" and sentiment != "positive"
        )
        is_actionable = intent in ("complaint", "question", "suggestion") or urgency in ("urgent", "elevated")
        suggested_reply = (
            self.preset.suggested_replies.get(issue_category)
            or self.preset.suggested_replies.get("other")
            or "Thank you for reaching out! Please send us a DM so our team can assist."
        )

        return {
            "language": language,
            "sentiment": sentiment,
            "sentiment_score": round(score, 2),
            "intent": intent,
            "issue_category": issue_category,
            "urgency": urgency,
            "churn_risk": churn_risk,
            "is_priority": is_priority,
            "is_spam": False,
            "is_actionable": is_actionable,
            "is_no_message": False,
            "aspects": aspects,
            "keywords": keywords,
            "suggested_reply": suggested_reply if is_actionable or intent == "praise" else "",
            "backend_used": "heuristic",
            "model_version": f"heuristic-1.1:{self.preset.key}",
            "preset_key": self.preset.key,
        }

    def _try_ollama_typesafe(self, text: str, post_context: str = "") -> dict[str, Any] | None:
        try:
            from typesafe_sdk import Choice, Noul, Score, TypeSafeClient
        except ImportError:
            return None

        base = self._heuristic_analyze(text, post_context)
        if base["is_no_message"]:
            return base

        cat_criteria = dict(self.preset.categories)
        if "other" not in cat_criteria:
            cat_criteria["other"] = "General feedback or anything outside the categories above."

        questions = {
            "issue": Choice(
                instructions="Choose the primary issue or topic category mentioned in the comment.",
                criteria=cat_criteria,
            ),
            "sentiment": Score(
                instructions="Score the customer's emotional tone from 0 (very negative) to 2 (very positive).",
                criteria=["negative", "neutral", "positive"],
            ),
            "urgency": Choice(
                instructions="Determine how quickly support needs to respond.",
                criteria={
                    "routine": "General feedback, praise, minor inquiry.",
                    "elevated": "Ongoing service issue or billing frustration needing timely follow-up.",
                    "urgent": "Complete outage, missing banking OTP, fraud, or severe disruption.",
                },
            ),
            "spam": Choice(
                instructions="Is this unsolicited spam/scam or a genuine comment?",
                criteria={"spam": "Scam, crypto/forex ad, giveaway spam, malicious links.", "not_spam": "Genuine comment."},
            ),
            "churn_risk": Noul(
                instructions="Likelihood the customer threatens to leave, cancel, or switch to a competitor.",
            ),
        }

        try:
            with TypeSafeClient(
                timeout=self.timeout,
                api_key=self.ollama_api_key,
                base_url=self.ollama_base_url,
            ) as client:
                state = {"comment": text}
                if post_context:
                    state["post_context"] = post_context
                res = client.system_one(state=state, questions=questions, model=self.ollama_model)
                spam = res.choices["spam"].choice == "spam"
                raw_score = float(res.scores["sentiment"].score)  # 0..2
                norm_score = max(0.0, min(1.0, raw_score / 2.0))
                sentiment = ["negative", "neutral", "positive"][max(0, min(2, round(raw_score)))]
                churn_risk = round(max(0.0, min(1.0, float(res.nouls["churn_risk"].noul))), 2)
                issue = res.choices["issue"].choice
                urgency = res.choices["urgency"].choice
                base.update(
                    {
                        "sentiment": "neutral" if spam else sentiment,
                        "sentiment_score": 0.5 if spam else round(norm_score, 2),
                        "issue_category": "other" if spam else issue,
                        "urgency": "routine" if spam else urgency,
                        "churn_risk": 0.0 if spam else churn_risk,
                        "is_spam": spam,
                        "intent": "spam" if spam else base["intent"],
                        "is_priority": (not spam) and ((sentiment == "negative" and churn_risk >= self.churn_threshold) or urgency == "urgent"),
                        "is_actionable": (not spam) and (urgency in ("urgent", "elevated") or sentiment == "negative" or base["intent"] in ("question", "suggestion")),
                        "suggested_reply": "" if spam else (self.preset.suggested_replies.get(issue) or base["suggested_reply"]),
                        "backend_used": "ollama_typesafe",
                        "model_version": f"{self.ollama_model}:{self.preset.key}",
                    }
                )
                return base
        except Exception:
            return None

    def _try_openai(self, text: str, post_context: str = "") -> dict[str, Any] | None:
        if not settings.OPENAI_API_KEY:
            return None
        try:
            import httpx
        except ImportError:
            return None

        base = self._heuristic_analyze(text, post_context)
        if base["is_no_message"]:
            return base

        cats = list(self.preset.categories.keys())
        prompt = (
            f"Analyze this social media comment. Return strictly JSON with keys: "
            f"language (en|si|ta|mixed), sentiment (positive|neutral|negative), sentiment_score (0.0-1.0), "
            f"intent (complaint|suggestion|question|praise|spam|other), issue_category (one of {cats}), "
            f"urgency (routine|elevated|urgent), churn_risk (0.0-1.0), is_spam (bool), "
            f"is_actionable (bool), keywords (list of short strings), suggested_reply (concise polite brand reply).\n"
            f"Post context: {post_context or 'N/A'}\nComment: {text}"
        )
        try:
            resp = httpx.post(
                f"{settings.OPENAI_BASE_URL.rstrip('/')}/chat/completions",
                headers={"Authorization": f"Bearer {settings.OPENAI_API_KEY}"},
                json={
                    "model": settings.OPENAI_MODEL,
                    "messages": [
                        {"role": "system", "content": "Return only valid JSON."},
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": 0.1,
                },
                timeout=30.0,
            )
            resp.raise_for_status()
            content = resp.json()["choices"][0]["message"]["content"]
            start, end = content.find("{"), content.rfind("}") + 1
            parsed = json.loads(content[start:end])
            base.update(
                {
                    "language": parsed.get("language", base["language"]),
                    "sentiment": parsed.get("sentiment", base["sentiment"]),
                    "sentiment_score": round(max(0.0, min(1.0, float(parsed.get("sentiment_score", base["sentiment_score"])))), 2),
                    "intent": parsed.get("intent", base["intent"]),
                    "issue_category": parsed.get("issue_category", base["issue_category"]),
                    "urgency": parsed.get("urgency", base["urgency"]),
                    "churn_risk": round(max(0.0, min(1.0, float(parsed.get("churn_risk", base["churn_risk"])))), 2),
                    "is_spam": bool(parsed.get("is_spam", base["is_spam"])),
                    "is_actionable": bool(parsed.get("is_actionable", base["is_actionable"])),
                    "keywords": parsed.get("keywords", base["keywords"])[:8],
                    "suggested_reply": parsed.get("suggested_reply", base["suggested_reply"]),
                    "backend_used": "openai",
                    "model_version": f"{settings.OPENAI_MODEL}:{self.preset.key}",
                }
            )
            base["is_priority"] = (not base["is_spam"]) and (
                (base["sentiment"] == "negative" and base["churn_risk"] >= self.churn_threshold)
                or base["urgency"] == "urgent"
            )
            return base
        except Exception:
            return None

    def _try_gemini(self, text: str, post_context: str = "") -> dict[str, Any] | None:
        if not settings.GEMINI_API_KEY:
            return None
        try:
            import httpx
        except ImportError:
            return None

        base = self._heuristic_analyze(text, post_context)
        if base["is_no_message"]:
            return base

        cats = list(self.preset.categories.keys())
        prompt = (
            f"Analyze this social media comment. Return strictly JSON with keys: "
            f"language (en|si|ta|mixed), sentiment (positive|neutral|negative), sentiment_score (0.0-1.0), "
            f"intent (complaint|suggestion|question|praise|spam|other), issue_category (one of {cats}), "
            f"urgency (routine|elevated|urgent), churn_risk (0.0-1.0), is_spam (bool), "
            f"is_actionable (bool), keywords (list of short strings), suggested_reply (concise polite brand reply).\n"
            f"Post context: {post_context or 'N/A'}\nComment: {text}"
        )
        try:
            model = settings.GEMINI_MODEL or "gemini-2.5-flash"
            resp = httpx.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                headers={"Content-Type": "application/json", "x-goog-api-key": settings.GEMINI_API_KEY},
                json={"contents": [{"parts": [{"text": prompt}]}]},
                timeout=25.0,
            )
            resp.raise_for_status()
            parts = ((((resp.json().get("candidates") or [{}])[0]).get("content") or {}).get("parts") or [])
            content = "\n".join(str(p.get("text") or "") for p in parts if p.get("text"))
            start, end = content.find("{"), content.rfind("}") + 1
            parsed = json.loads(content[start:end])
            base.update(
                {
                    "language": parsed.get("language", base["language"]),
                    "sentiment": parsed.get("sentiment", base["sentiment"]),
                    "sentiment_score": round(max(0.0, min(1.0, float(parsed.get("sentiment_score", base["sentiment_score"])))), 2),
                    "intent": parsed.get("intent", base["intent"]),
                    "issue_category": parsed.get("issue_category", base["issue_category"]),
                    "urgency": parsed.get("urgency", base["urgency"]),
                    "churn_risk": round(max(0.0, min(1.0, float(parsed.get("churn_risk", base["churn_risk"])))), 2),
                    "is_spam": bool(parsed.get("is_spam", base["is_spam"])),
                    "is_actionable": bool(parsed.get("is_actionable", base["is_actionable"])),
                    "keywords": parsed.get("keywords", base["keywords"])[:8],
                    "suggested_reply": parsed.get("suggested_reply", base["suggested_reply"]),
                    "backend_used": "gemini",
                    "model_version": f"{model}:{self.preset.key}",
                }
            )
            base["is_priority"] = (not base["is_spam"]) and (
                (base["sentiment"] == "negative" and base["churn_risk"] >= self.churn_threshold)
                or base["urgency"] == "urgent"
            )
            return base
        except Exception:
            return None

    def analyze(self, text: str, post_context: str = "") -> dict[str, Any]:
        clean = (text or "").strip()
        if not clean:
            return self._empty_result(text)

        if self.backend == "heuristic":
            return self._heuristic_analyze(clean, post_context)
        if self.backend == "ollama_typesafe":
            return self._try_ollama_typesafe(clean, post_context) or self._heuristic_analyze(clean, post_context)
        if self.backend == "gemini":
            return self._try_gemini(clean, post_context) or self._heuristic_analyze(clean, post_context)
        if self.backend == "openai":
            return self._try_openai(clean, post_context) or self._heuristic_analyze(clean, post_context)

        # auto mode
        res = self._try_ollama_typesafe(clean, post_context)
        if res is not None:
            return res
        res = self._try_gemini(clean, post_context)
        if res is not None:
            return res
        res = self._try_openai(clean, post_context)
        if res is not None:
            return res
        return self._heuristic_analyze(clean, post_context)
