"""Markdown runbook store with a small BM25 index over ``##`` sections (no external deps)."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from aic.domain import RunbookHit

_TOKEN = re.compile(r"[a-z0-9]+")
_STOP = {"the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "is", "it", "be", "with", "if", "by"}


def tokenize(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOP]


@dataclass
class _Section:
    runbook: str
    title: str
    heading: str
    text: str
    tokens: list[str]


class MarkdownRunbookStore:
    def __init__(self, directory: Path, k1: float = 1.4, b: float = 0.75) -> None:
        self._sections: list[_Section] = []
        for path in sorted(directory.glob("*.md")):
            self._index_file(path)
        self._k1, self._b = k1, b
        n = len(self._sections) or 1
        self._avgdl = sum(len(s.tokens) for s in self._sections) / n
        df: Counter[str] = Counter()
        for s in self._sections:
            df.update(set(s.tokens))
        self._idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}

    def _index_file(self, path: Path) -> None:
        text = path.read_text(encoding="utf-8")
        title_match = re.search(r"^# (.+)$", text, re.MULTILINE)
        title = title_match.group(1).strip() if title_match else path.stem
        parts = re.split(r"^## ", text, flags=re.MULTILINE)
        intro = parts[0]
        for part in parts[1:]:
            heading, _, body = part.partition("\n")
            body = body.strip()
            # title + intro words are added to each section so "which runbook" matches too
            tokens = tokenize(f"{title} {title} {heading} {body} {intro}")
            self._sections.append(_Section(path.stem, title, heading.strip(), body, tokens))

    def search(self, query: str, k: int = 3) -> list[RunbookHit]:
        q = tokenize(query)
        scored: list[tuple[float, _Section]] = []
        for s in self._sections:
            tf = Counter(s.tokens)
            dl = len(s.tokens)
            score = 0.0
            for t in q:
                if t not in tf:
                    continue
                f = tf[t]
                score += self._idf.get(t, 0.0) * f * (self._k1 + 1) / (
                    f + self._k1 * (1 - self._b + self._b * dl / self._avgdl))
            if score > 0:
                scored.append((score, s))
        scored.sort(key=lambda x: -x[0])
        return [RunbookHit(runbook=s.runbook, title=s.title, section=s.heading,
                           excerpt=s.text[:600], score=round(score, 3)) for score, s in scored[:k]]
