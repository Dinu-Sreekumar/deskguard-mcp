"""Hybrid RAG tool: pure-Python BM25 + pluggable dense embeddings with RRF fusion."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx

from shared.config import DeskGuardSettings
from shared.db import AuditStore
from shared.sanitize import sanitize_text, wrap_untrusted
from shared.schemas import EvidenceEnvelope, new_id, sha256_prefixed

# Security-aware tokenizer preserving CVEs, MITRE IDs, IPv4 addresses, ports, and words.
_TOKEN_RE = re.compile(
    r"(?:cve-\d{4}-\d{4,7}|t\d{4}(?:\.\d{3})?|\d{1,3}(?:\.\d{1,3}){3}|[a-z0-9_]+)",
    re.IGNORECASE,
)


def tokenize(text: str) -> list[str]:
    return [tok.lower() for tok in _TOKEN_RE.findall(text)]


@dataclass
class RunbookDoc:
    doc_id: str
    title: str
    content: str
    source: str
    tainted: bool = False
    tags: list[str] = field(default_factory=list)


class Embedder(Protocol):
    """Pluggable dense/semantic vector embedder."""

    def fit(self, corpus: list[str]) -> None: ...
    def embed(self, texts: list[str]) -> list[list[float]]: ...


class TfidfLsaEmbedder:
    """Zero-dependency pure-Python normalized word+char-ngram vector embedder (Python 3.15 safe)."""

    def __init__(self) -> None:
        self._idf: dict[str, float] = {}
        self._vocab: list[str] = []

    @staticmethod
    def _features(text: str) -> list[str]:
        words = tokenize(text)
        feats = list(words)
        # Add word bigrams and character 4-grams for fuzzy/morphological matching
        for i in range(len(words) - 1):
            feats.append(f"{words[i]}_{words[i + 1]}")
        lower = re.sub(r"\s+", " ", text.lower())
        for i in range(max(0, len(lower) - 3)):
            gram = lower[i : i + 4]
            if gram.strip():
                feats.append(f"c:{gram}")
        return feats

    def fit(self, corpus: list[str]) -> None:
        df: Counter[str] = Counter()
        n = max(1, len(corpus))
        for doc in corpus:
            for feat in set(self._features(doc)):
                df[feat] += 1
        # Keep top distinctive features (bounded dimension)
        common = [f for f, _ in df.most_common(2048)]
        self._vocab = common
        self._idf = {f: math.log((n + 1.0) / (df[f] + 1.0)) + 1.0 for f in common}

    def embed(self, texts: list[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for text in texts:
            counts = Counter(self._features(text))
            total = sum(counts.values()) or 1.0
            vec: list[float] = []
            norm_sq = 0.0
            for feat in self._vocab:
                if feat in counts:
                    val = (counts[feat] / total) * self._idf[feat]
                else:
                    val = 0.0
                vec.append(val)
                norm_sq += val * val
            norm = math.sqrt(norm_sq) or 1.0
            vectors.append([v / norm for v in vec])
        return vectors


class OpenAICompatEmbedder:
    """Optional remote OpenAI-compatible embeddings client (Ollama, vLLM, OpenAI)."""

    def __init__(self, base_url: str, model: str, api_key: str = "", timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout = timeout
        self._fallback = TfidfLsaEmbedder()
        self._use_fallback = False

    def fit(self, corpus: list[str]) -> None:
        self._fallback.fit(corpus)

    def embed(self, texts: list[str]) -> list[list[float]]:
        if self._use_fallback:
            return self._fallback.embed(texts)
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        try:
            resp = httpx.post(
                f"{self.base_url}/embeddings",
                json={"model": self.model, "input": texts},
                headers=headers,
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()["data"]
            data_sorted = sorted(data, key=lambda item: item.get("index", 0))
            return [[float(x) for x in item["embedding"]] for item in data_sorted]
        except Exception:
            self._use_fallback = True
            return self._fallback.embed(texts)


class BM25Index:
    """Pure-Python BM25Okapi index."""

    def __init__(self, corpus: list[str], k1: float = 1.5, b: float = 0.75) -> None:
        self.k1 = k1
        self.b = b
        self.doc_tokens = [tokenize(text) for text in corpus]
        self.doc_lens = [len(t) for t in self.doc_tokens]
        self.avgdl = (sum(self.doc_lens) / len(self.doc_lens)) if self.doc_lens else 1.0
        self.tfs = [Counter(t) for t in self.doc_tokens]
        df: Counter[str] = Counter()
        for t in self.doc_tokens:
            for tok in set(t):
                df[tok] += 1
        n = len(self.doc_tokens)
        self.idf = {
            tok: math.log((n - freq + 0.5) / (freq + 0.5) + 1.0) for tok, freq in df.items()
        }

    def score(self, query: str) -> list[float]:
        q_tokens = tokenize(query)
        scores: list[float] = []
        for idx, tf in enumerate(self.tfs):
            dl = self.doc_lens[idx]
            denom_norm = self.k1 * (1.0 - self.b + self.b * (dl / self.avgdl))
            total = 0.0
            for q in q_tokens:
                freq = tf.get(q, 0)
                if freq:
                    total += self.idf.get(q, 0.0) * ((freq * (self.k1 + 1.0)) / (freq + denom_norm))
            scores.append(total)
        return scores


class GraphEnricher(Protocol):
    """Optional Phase 4/5 KG hook: Process -> Port -> CVE -> Mitigation."""

    def enrich(self, query: str, docs: list[dict[str, Any]]) -> list[dict[str, Any]]: ...


def _cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def reciprocal_rank_fusion(rankings: list[list[int]], k: int = 60) -> list[tuple[int, float]]:
    scores: dict[int, float] = {}
    for ranking in rankings:
        for rank, doc_idx in enumerate(ranking):
            scores[doc_idx] = scores.get(doc_idx, 0.0) + (1.0 / (k + rank + 1))
    return sorted(scores.items(), key=lambda pair: pair[1], reverse=True)


def load_runbooks(runbooks_dir: Path) -> list[RunbookDoc]:
    docs: list[RunbookDoc] = []
    if not runbooks_dir.exists():
        return docs
    for path in sorted(runbooks_dir.iterdir()):
        if path.suffix.lower() == ".md":
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            first_line = text.splitlines()[0].lstrip("# ").strip() if text else path.stem
            # External/untrusted runbooks named with 'external_' or 'untrusted_' are flagged tainted
            tainted = path.stem.lower().startswith(("external_", "untrusted_"))
            docs.append(
                RunbookDoc(
                    doc_id=path.stem,
                    title=first_line,
                    content=text,
                    source=f"runbook:{path.name}",
                    tainted=tainted,
                )
            )
        elif path.suffix.lower() == ".json":
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                items = raw if isinstance(raw, list) else [raw]
                for idx, item in enumerate(items):
                    if isinstance(item, dict) and "content" in item:
                        docs.append(
                            RunbookDoc(
                                doc_id=str(item.get("doc_id", f"{path.stem}_{idx}")),
                                title=str(item.get("title", path.stem)),
                                content=str(item["content"]),
                                source=str(item.get("source", f"runbook:{path.name}")),
                                tainted=bool(item.get("tainted", False)),
                                tags=[str(t) for t in item.get("tags", [])],
                            )
                        )
            except Exception:
                continue
    return docs


class HybridSearchIndex:
    """Combines BM25 and pluggable dense vectors using Reciprocal Rank Fusion (RRF)."""

    def __init__(
        self,
        docs: list[RunbookDoc],
        embedder: Embedder | None = None,
        kg_enricher: GraphEnricher | None = None,
    ) -> None:
        self.docs = docs
        self.embedder: Embedder = embedder or TfidfLsaEmbedder()
        self.kg_enricher = kg_enricher
        corpus = [f"{d.title}\n{d.content}\n{' '.join(d.tags)}" for d in docs]
        self.bm25 = BM25Index(corpus)
        self.embedder.fit(corpus)
        self.doc_vectors = self.embedder.embed(corpus) if corpus else []

    def search(self, query: str, top_k: int = 5) -> list[dict[str, Any]]:
        if not self.docs:
            return []
        top_k = max(1, min(int(top_k), 25))
        bm25_scores = self.bm25.score(query)
        bm25_rank = sorted(range(len(self.docs)), key=lambda i: bm25_scores[i], reverse=True)

        q_vec = self.embedder.embed([query])[0]
        dense_scores = [_cosine(q_vec, dv) for dv in self.doc_vectors]
        dense_rank = sorted(range(len(self.docs)), key=lambda i: dense_scores[i], reverse=True)

        fused = reciprocal_rank_fusion([bm25_rank, dense_rank], k=60)[:top_k]
        results: list[dict[str, Any]] = []
        for idx, rrf_score in fused:
            doc = self.docs[idx]
            snippet = doc.content[:1200]
            if doc.tainted:
                snippet = wrap_untrusted(snippet)
            else:
                snippet = sanitize_text(snippet, max_length=1200)
            results.append(
                {
                    "doc_id": doc.doc_id,
                    "title": sanitize_text(doc.title, max_length=200),
                    "source": doc.source,
                    "tainted": doc.tainted,
                    "rrf_score": round(rrf_score, 6),
                    "bm25_score": round(bm25_scores[idx], 4),
                    "dense_score": round(dense_scores[idx], 4),
                    "snippet": snippet,
                }
            )
        if self.kg_enricher is not None:
            results = self.kg_enricher.enrich(query, results)
        return results


def _same_origin(url_a: str, url_b: str) -> bool:
    a = urlsplit(url_a)
    b = urlsplit(url_b)
    return bool(a.scheme and a.netloc and a.scheme.lower() == b.scheme.lower() and a.netloc.lower() == b.netloc.lower())


def build_embedder(settings: DeskGuardSettings) -> Embedder:
    if settings.embedding_backend == "openai_compat":
        api_key = settings.embedding_api_key.strip()
        if not api_key and _same_origin(settings.embedding_base_url, settings.llm_base_url):
            api_key = settings.llm_api_key
        return OpenAICompatEmbedder(
            base_url=settings.embedding_base_url,
            model=settings.embedding_model,
            api_key=api_key,
            timeout=settings.embedding_timeout_seconds,
        )
    return TfidfLsaEmbedder()


def execute_hybrid_search(
    *,
    index: HybridSearchIndex,
    audit_store: AuditStore,
    incident_id: str,
    query: str,
    top_k: int = 5,
    actor: str = "agent:forensics",
) -> EvidenceEnvelope:
    rows = index.search(query=query, top_k=top_k)
    tainted = any(bool(r.get("tainted")) for r in rows)
    taint_fields = ["snippet"] if tainted else []
    evidence_id = new_id("ev")
    envelope = EvidenceEnvelope(
        evidence_id=evidence_id,
        incident_id=incident_id,
        source="rag:runbooks_rrf",
        query_hash=sha256_prefixed({"query": query, "top_k": top_k}),
        tainted=tainted,
        taint_fields=taint_fields,
        rows=rows,
        truncated=False,
    )
    audit_store.record_evidence(envelope)
    audit_store.append(
        incident_id=incident_id,
        evidence_id=evidence_id,
        tool_name="hybrid_search",
        actor=actor,
        decision="ALLOWED",
        tainted_context=tainted,
        details={"results": len(rows)},
    )
    return envelope
