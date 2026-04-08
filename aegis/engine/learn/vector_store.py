"""Vector Store — semantic search over past findings and patterns.

Simple implementation using TF-IDF + cosine similarity.
Can be upgraded to pgvector for production use.
"""

from __future__ import annotations

import json
import math
import os
import re
from collections import Counter
from dataclasses import dataclass


@dataclass
class SearchResult:
    id: str
    content: str
    score: float
    metadata: dict


class VectorStore:
    """Lightweight vector store using TF-IDF for semantic search."""

    def __init__(self, data_dir: str):
        self.store_path = os.path.join(data_dir, "vector_store.json")
        self.documents: list[dict] = []  # {id, content, metadata, tf}
        self.idf: dict[str, float] = {}
        self._load()

    def _load(self) -> None:
        if os.path.exists(self.store_path):
            try:
                with open(self.store_path) as f:
                    data = json.load(f)
                    self.documents = data.get("documents", [])
                    self.idf = data.get("idf", {})
            except (json.JSONDecodeError, Exception):
                pass

    def save(self) -> None:
        os.makedirs(os.path.dirname(self.store_path), exist_ok=True)
        with open(self.store_path, "w") as f:
            json.dump({"documents": self.documents, "idf": self.idf}, f, default=str)

    def _tokenize(self, text: str) -> list[str]:
        return re.findall(r'\w+', text.lower())

    def _compute_tf(self, tokens: list[str]) -> dict[str, float]:
        counts = Counter(tokens)
        total = len(tokens)
        return {t: c / total for t, c in counts.items()} if total else {}

    def _rebuild_idf(self) -> None:
        n = len(self.documents)
        if n == 0:
            return
        doc_freq: Counter = Counter()
        for doc in self.documents:
            for term in set(doc.get("tf", {}).keys()):
                doc_freq[term] += 1
        self.idf = {
            term: math.log(n / (1 + freq))
            for term, freq in doc_freq.items()
        }

    def add(self, doc_id: str, content: str, metadata: dict | None = None) -> None:
        """Add a document to the store."""
        # Deduplicate
        self.documents = [d for d in self.documents if d["id"] != doc_id]

        tokens = self._tokenize(content)
        tf = self._compute_tf(tokens)
        self.documents.append({
            "id": doc_id,
            "content": content,
            "metadata": metadata or {},
            "tf": tf,
        })
        self._rebuild_idf()
        self.save()

    def search(self, query: str, top_k: int = 10) -> list[SearchResult]:
        """Search for similar documents using TF-IDF cosine similarity."""
        query_tokens = self._tokenize(query)
        query_tf = self._compute_tf(query_tokens)

        # Query vector
        query_vec = {t: tf * self.idf.get(t, 0) for t, tf in query_tf.items()}
        query_norm = math.sqrt(sum(v ** 2 for v in query_vec.values()))
        if query_norm == 0:
            return []

        results = []
        for doc in self.documents:
            doc_tf = doc.get("tf", {})
            doc_vec = {t: tf * self.idf.get(t, 0) for t, tf in doc_tf.items()}
            doc_norm = math.sqrt(sum(v ** 2 for v in doc_vec.values()))
            if doc_norm == 0:
                continue

            dot = sum(query_vec.get(t, 0) * doc_vec.get(t, 0)
                      for t in set(query_vec) | set(doc_vec))
            score = dot / (query_norm * doc_norm)

            results.append(SearchResult(
                id=doc["id"],
                content=doc["content"][:500],
                score=score,
                metadata=doc.get("metadata", {}),
            ))

        results.sort(key=lambda r: r.score, reverse=True)
        return results[:top_k]

    def get_count(self) -> int:
        return len(self.documents)
