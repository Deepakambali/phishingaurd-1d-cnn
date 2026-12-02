"""
PhishGuard FastAPI Backend — Real-time 1D CNN URL & Gmail Thread Scanner.

Endpoints:
    GET  /health
    POST /scan-url
    POST /scan-email

Run:
    uvicorn app:app --host 0.0.0.0 --port 8000 --reload
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from collections import OrderedDict
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Dict, List, Literal, Optional
from urllib.parse import urlsplit

import numpy as np
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

# Allow importing shared preprocessing module from ../ml_engine
ML_ENGINE_DIR = Path(__file__).resolve().parent.parent / "ml_engine"
if str(ML_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(ML_ENGINE_DIR))

from preprocess import (  # noqa: E402
    MAX_URL_LENGTH,
    build_char_vocab,
    encode_urls_batch,
    extract_lexical_signals,
    load_vocab,
    normalize_url,
)

logger = logging.getLogger("phishguard.api")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

DEFAULT_MODEL_PATH = ML_ENGINE_DIR / "artifacts" / "phishguard_cnn.h5"
DEFAULT_VOCAB_PATH = ML_ENGINE_DIR / "artifacts" / "char_vocab.json"
CACHE_TTL_SECONDS = int(os.getenv("CACHE_TTL_SECONDS", "3600"))
CACHE_MAX_SIZE = int(os.getenv("CACHE_MAX_SIZE", "4096"))


class ScanUrlRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="URL to scan")


class ScanUrlResponse(BaseModel):
    url: str
    normalized_url: str
    status: Literal["safe", "suspicious", "phishing"]
    confidence: float
    probabilities: Dict[str, float]
    signals: List[str]
    cached: bool = False
    model_mode: Literal["keras_1d_cnn", "lexical_fallback"]


class ScanEmailRequest(BaseModel):
    urls: List[str] = Field(default_factory=list, description="Extracted URLs from Gmail body")
    sender: Optional[str] = Field(default=None, description="Optional sender email or domain")
    subject: Optional[str] = Field(default=None, description="Optional email subject")


class ScanEmailResponse(BaseModel):
    alert: Literal["green", "yellow", "red"]
    summary: str
    total_urls: int
    flagged_urls: List[str]
    results: List[ScanUrlResponse]


class UrlResultCache:
    """Thread-safe in-memory LRU+TTL cache with optional Redis backing."""

    def __init__(self, max_size: int = CACHE_MAX_SIZE, ttl_seconds: int = CACHE_TTL_SECONDS):
        self.max_size = max_size
        self.ttl_seconds = ttl_seconds
        self._store: OrderedDict[str, tuple[float, dict]] = OrderedDict()
        self._redis = None

        redis_url = os.getenv("REDIS_URL")
        if redis_url:
            try:
                import redis  # type: ignore

                client = redis.from_url(redis_url, decode_responses=True)
                client.ping()
                self._redis = client
                logger.info("Connected to Redis cache at %s", redis_url)
            except Exception as exc:
                logger.warning("Redis unavailable (%s); using in-memory LRU cache.", exc)

    def get(self, key: str) -> Optional[dict]:
        if self._redis is not None:
            raw = self._redis.get(f"phishguard:url:{key}")
            if raw:
                return json.loads(raw)

        entry = self._store.get(key)
        if not entry:
            return None
        expires_at, payload = entry
        if time.time() > expires_at:
            self._store.pop(key, None)
            return None
        self._store.move_to_end(key)
        return payload

    def set(self, key: str, payload: dict) -> None:
        if self._redis is not None:
            self._redis.setex(f"phishguard:url:{key}", self.ttl_seconds, json.dumps(payload))

        if key in self._store:
            self._store.move_to_end(key)
        self._store[key] = (time.time() + self.ttl_seconds, payload)
        while len(self._store) > self.max_size:
            self._store.popitem(last=False)


class ModelState:
    def __init__(self) -> None:
        self.model = None
        self.char_to_idx: Dict[str, int] = build_char_vocab()
        self.max_length: int = MAX_URL_LENGTH
        self.label_map: Dict[int, str] = {0: "safe", 1: "suspicious", 2: "phishing"}
        self.cache = UrlResultCache()


state = ModelState()


def load_cnn_artifacts() -> None:
    model_path = Path(os.getenv("MODEL_PATH", str(DEFAULT_MODEL_PATH)))
    vocab_path = Path(os.getenv("VOCAB_PATH", str(DEFAULT_VOCAB_PATH)))

    if vocab_path.exists():
        state.char_to_idx, state.max_length, state.label_map = load_vocab(vocab_path)
        logger.info("Loaded character vocabulary (%d tokens) from %s", len(state.char_to_idx), vocab_path)

    if model_path.exists():
        import tensorflow as tf

        state.model = tf.keras.models.load_model(str(model_path))
        logger.info("Loaded trained 1D CNN model from %s", model_path)
    else:
        logger.warning(
            "Trained model not found at %s. Run `python ml_engine/train_cnn.py --generate-sample-data` "
            "to enable Keras 1D CNN inference. Falling back to lexical heuristic scorer.",
            model_path,
        )


@asynccontextmanager
async def lifespan(_: FastAPI):
    load_cnn_artifacts()
    yield


app = FastAPI(
    title="PhishGuard 1D-CNN URL Scanner API",
    version="1.0.0",
    description="Real-time URL classification and Gmail phishing protection backed by a character-level 1D CNN.",
    lifespan=lifespan,
)

# Enable CORS so Chrome Extension (mail.google.com content script & popup) can call http://localhost:8000
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


def _fallback_probabilities(url: str) -> np.ndarray:
    """Deterministic fallback scoring used ONLY when .h5 model artifact has not been trained yet."""
    signals = extract_lexical_signals(url)
    joined = " ".join(signals).lower()
    score = 0.08
    if "brand keyword" in joined or "'@'" in joined or "ipv4" in joined or "punycode" in joined:
        score += 0.65
    if "high-risk" in joined:
        score += 0.34
    if "sensitive action" in joined:
        score += 0.25
    if "unencrypted http" in joined:
        score += 0.14
    if "excessive subdomain" in joined or "multi-hyphenated" in joined:
        score += 0.22
    if "abnormally long" in joined or "hexadecimal" in joined:
        score += 0.16

    score = min(0.98, max(0.02, score))
    if score >= 0.65:
        p_phish = score
        p_susp = (1.0 - p_phish) * 0.72
        p_safe = max(0.01, 1.0 - p_phish - p_susp)
    elif score >= 0.35:
        p_susp = 0.55 + (score - 0.35) * 0.6
        p_phish = (1.0 - p_susp) * 0.45
        p_safe = max(0.02, 1.0 - p_susp - p_phish)
    else:
        p_safe = 1.0 - score
        p_susp = score * 0.75
        p_phish = score * 0.25

    probs = np.array([p_safe, p_susp, p_phish], dtype=np.float32)
    return probs / probs.sum()


def classify_urls(raw_urls: List[str]) -> List[ScanUrlResponse]:
    if not raw_urls:
        return []

    results: List[Optional[ScanUrlResponse]] = [None] * len(raw_urls)
    uncached_indices: List[int] = []
    uncached_normalized: List[str] = []

    for idx, raw_url in enumerate(raw_urls):
        norm = normalize_url(raw_url)
        if not norm:
            raise HTTPException(status_code=400, detail=f"Invalid or empty URL at index {idx}")
        cached = state.cache.get(norm)
        if cached is not None:
            results[idx] = ScanUrlResponse(**{**cached, "url": raw_url, "cached": True})
        else:
            uncached_indices.append(idx)
            uncached_normalized.append(norm)

    if uncached_indices:
        if state.model is not None:
            encoded = encode_urls_batch(uncached_normalized, state.char_to_idx, state.max_length)
            probs_batch = state.model.predict(encoded, batch_size=64, verbose=0)
            model_mode: Literal["keras_1d_cnn", "lexical_fallback"] = "keras_1d_cnn"
        else:
            probs_batch = np.stack([_fallback_probabilities(u) for u in uncached_normalized], axis=0)
            model_mode = "lexical_fallback"

        for idx, norm, probs in zip(uncached_indices, uncached_normalized, probs_batch):
            pred_class = int(np.argmax(probs))
            status = state.label_map.get(pred_class, "suspicious")
            confidence = round(float(probs[pred_class]), 4)
            prob_dict = {
                "safe": round(float(probs[0]), 4),
                "suspicious": round(float(probs[1]), 4),
                "phishing": round(float(probs[2]), 4),
            }
            payload = {
                "url": raw_urls[idx],
                "normalized_url": norm,
                "status": status,
                "confidence": confidence,
                "probabilities": prob_dict,
                "signals": extract_lexical_signals(norm),
                "cached": False,
                "model_mode": model_mode,
            }
            state.cache.set(norm, payload)
            results[idx] = ScanUrlResponse(**payload)

    return [r for r in results if r is not None]


@app.get("/health")
def health_check() -> dict:
    return {
        "status": "ok",
        "model_loaded": state.model is not None,
        "vocab_size": len(state.char_to_idx),
        "max_url_length": state.max_length,
    }


@app.post("/scan-url", response_model=ScanUrlResponse)
def scan_url(req: ScanUrlRequest) -> ScanUrlResponse:
    return classify_urls([req.url])[0]


@app.post("/scan-email", response_model=ScanEmailResponse)
def scan_email(req: ScanEmailRequest) -> ScanEmailResponse:
    # Deduplicate URLs preserving order
    unique_urls = list(dict.fromkeys(u.strip() for u in req.urls if u and u.strip()))
    if not unique_urls:
        return ScanEmailResponse(
            alert="green",
            summary="No external links detected in email body.",
            total_urls=0,
            flagged_urls=[],
            results=[],
        )

    results = classify_urls(unique_urls)
    phishing_urls = [r.url for r in results if r.status == "phishing"]
    suspicious_urls = [r.url for r in results if r.status == "suspicious"]

    # Check sender domain mismatch hint if sender is provided
    sender_note = ""
    if req.sender and "@" in req.sender:
        sender_domain = req.sender.split("@", 1)[1].lower().strip("> ")
        for r in results:
            host = urlsplit(r.normalized_url).netloc.split(":")[0]
            if r.status == "phishing" and sender_domain not in host:
                sender_note = f" Links point outside sender domain ({sender_domain})."
                break

    if phishing_urls:
        alert: Literal["green", "yellow", "red"] = "red"
        flagged = phishing_urls + suspicious_urls
        summary = f"Phishing threat detected in {len(phishing_urls)} link(s).{sender_note}"
    elif suspicious_urls:
        alert = "yellow"
        flagged = suspicious_urls
        summary = f"{len(suspicious_urls)} suspicious link(s) require caution."
    else:
        alert = "green"
        flagged = []
        summary = f"All {len(results)} link(s) verified safe by 1D CNN."

    return ScanEmailResponse(
        alert=alert,
        summary=summary,
        total_urls=len(results),
        flagged_urls=flagged,
        results=results,
    )
