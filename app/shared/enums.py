"""Shared domain enums across Persona LinkedIn, Facebook, and Analyzer modules."""

from enum import Enum


class Sentiment(str, Enum):
    POSITIVE = "positive"
    NEUTRAL = "neutral"
    NEGATIVE = "negative"


class Intent(str, Enum):
    COMPLAINT = "complaint"
    SUGGESTION = "suggestion"
    QUESTION = "question"
    PRAISE = "praise"
    SPAM = "spam"
    OTHER = "other"


class Language(str, Enum):
    ENGLISH = "en"
    SINHALA = "si"
    TAMIL = "ta"
    MIXED = "mixed"  # Singlish / Tanglish / code-mixed


class Urgency(str, Enum):
    ROUTINE = "routine"
    ELEVATED = "elevated"
    URGENT = "urgent"


class TaskStatus(str, Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"


class AnalyzerBackend(str, Enum):
    AUTO = "auto"
    HEURISTIC = "heuristic"
    OLLAMA_TYPESAFE = "ollama_typesafe"
    OPENAI = "openai"


class Platform(str, Enum):
    LINKEDIN = "linkedin"
    FACEBOOK = "facebook"
