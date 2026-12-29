"""Optional OpenAI-compatible AI parser & executive summary generator for LinkedIn profiles."""

from __future__ import annotations

import json
from typing import Any

from app.core.config import settings


class LLMParser:
    def __init__(self, api_key: str | None = None, base_url: str | None = None, model: str | None = None):
        self.api_key = api_key or settings.OPENAI_API_KEY
        self.base_url = base_url or settings.OPENAI_BASE_URL
        self.model = model or settings.OPENAI_MODEL
        self.client = None
        if self.api_key:
            try:
                from openai import OpenAI
                self.client = OpenAI(api_key=self.api_key, base_url=self.base_url)
            except Exception:
                self.client = None

    @property
    def available(self) -> bool:
        return self.client is not None

    def parse_profile_html(self, html: str) -> dict[str, Any] | None:
        if not self.client:
            return None
        try:
            resp = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "Extract LinkedIn profile data as JSON with keys: name, headline, location, "
                            "about, experience, qualifications, skills, certifications, projects, publications. "
                            "Return only valid JSON."
                        ),
                    },
                    {"role": "user", "content": html[:12000]},
                ],
                temperature=0.1,
                max_tokens=1500,
            )
            content = resp.choices[0].message.content or ""
            start, end = content.find("{"), content.rfind("}") + 1
            if start >= 0 and end > start:
                return json.loads(content[start:end])
        except Exception:
            return None
        return None
