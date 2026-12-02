"""
URL Normalization & Character-Level Preprocessing for 1D CNN Phishing Detection.

Handles:
1. Canonical URL normalization (whitespace stripping, scheme normalization,
   punycode/IDN decoding safety, lowercase host normalization).
2. Fixed-length character vocabulary construction & serialization (`char_vocab.json`).
3. Integer sequence encoding & padding (default max_length=200).
4. Auxiliary lexical signal extraction for human-readable explainability.
"""

from __future__ import annotations

import json
import re
import string
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import urlsplit, urlunsplit

import numpy as np

MAX_URL_LENGTH = 200
PAD_TOKEN = "<PAD>"
UNK_TOKEN = "<UNK>"
PAD_IDX = 0
UNK_IDX = 1

# Printable ASCII vocabulary covering URL structure, delimiters, digits, and casing signals
DEFAULT_CHARSET = (
    string.ascii_lowercase
    + string.ascii_uppercase
    + string.digits
    + "-._~:/?#[]@!$&'()*+,;=%"
)

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click",
    "link", "zip", "mov", "support", "rest", "icu", "cam", "bid",
}

PHISHING_KEYWORDS = (
    "login", "signin", "verify", "update", "secure", "account",
    "banking", "confirm", "password", "credential", "wallet",
    "suspend", "unlock", "webscr", "oauth", "recovery",
)

BRAND_IMPERSONATION_TOKENS = (
    "google", "gmail", "paypal", "microsoft", "apple", "amazon",
    "netflix", "chase", "wellsfargo", "bankofamerica", "dropbox",
    "docusign", "coinbase", "binance", "instagram", "facebook",
)

IPV4_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
HEX_RUN_RE = re.compile(r"[0-9a-fA-F]{12,}")


def normalize_url(raw_url: str) -> str:
    """
    Normalize a raw URL string before character tokenization.

    - Strips surrounding whitespace and control characters.
    - Prepends http:// if scheme is missing so urlsplit parses host accurately.
    - Lowercases scheme and netloc (domain/port) while preserving path/query casing
      signals that attackers often use for obfuscation.
    - Strips default ports (:80 for http, :443 for https) and trailing slashes
      on empty paths.
    """
    cleaned = "".join(ch for ch in (raw_url or "").strip() if ord(ch) >= 32)
    if not cleaned:
        return ""

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = f"http://{cleaned}"

    try:
        parts = urlsplit(cleaned)
    except ValueError:
        return cleaned[:MAX_URL_LENGTH]

    scheme = parts.scheme.lower()
    netloc = parts.netloc.lower()

    if scheme == "http" and netloc.endswith(":80"):
        netloc = netloc[:-3]
    elif scheme == "https" and netloc.endswith(":443"):
        netloc = netloc[:-4]

    # Decode IDNA / Punycode hostnames to expose homograph patterns if valid
    host_only = netloc.split("@")[-1].split(":")[0]
    if host_only.startswith("xn--") or ".xn--" in host_only:
        try:
            decoded_host = host_only.encode("ascii").decode("idna")
            netloc = netloc.replace(host_only, decoded_host, 1)
        except UnicodeError:
            pass

    path = parts.path or ""
    if path == "/":
        path = ""

    normalized = urlunsplit((scheme, netloc, path, parts.query, ""))
    return normalized


def build_char_vocab(charset: str = DEFAULT_CHARSET) -> Dict[str, int]:
    """Create a deterministic character-to-index vocabulary."""
    vocab: Dict[str, int] = {PAD_TOKEN: PAD_IDX, UNK_TOKEN: UNK_IDX}
    for idx, ch in enumerate(charset, start=2):
        if ch not in vocab:
            vocab[ch] = idx
    return vocab


def save_vocab(
    vocab: Dict[str, int],
    output_path: str | Path,
    max_length: int = MAX_URL_LENGTH,
    label_map: Dict[int, str] | None = None,
) -> None:
    """Persist tokenizer vocabulary and preprocessing configuration to JSON."""
    payload = {
        "max_length": max_length,
        "pad_token": PAD_TOKEN,
        "unk_token": UNK_TOKEN,
        "vocab_size": len(vocab),
        "char_to_idx": vocab,
        "label_map": label_map or {0: "safe", 1: "suspicious", 2: "phishing"},
    }
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)


def load_vocab(vocab_path: str | Path) -> Tuple[Dict[str, int], int, Dict[int, str]]:
    """Load persisted tokenizer vocabulary, max_length, and label mapping."""
    with open(vocab_path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    char_to_idx: Dict[str, int] = payload["char_to_idx"]
    max_length = int(payload.get("max_length", MAX_URL_LENGTH))
    raw_labels = payload.get("label_map", {"0": "safe", "1": "suspicious", "2": "phishing"})
    label_map = {int(k): str(v) for k, v in raw_labels.items()}
    return char_to_idx, max_length, label_map


def encode_url(
    url: str,
    char_to_idx: Dict[str, int],
    max_length: int = MAX_URL_LENGTH,
) -> np.ndarray:
    """
    Convert a single URL into a fixed-length integer sequence of shape (max_length,).
    """
    normalized = normalize_url(url)
    seq = np.full((max_length,), PAD_IDX, dtype=np.int32)
    for i, ch in enumerate(normalized[:max_length]):
        seq[i] = char_to_idx.get(ch, UNK_IDX)
    return seq


def encode_urls_batch(
    urls: List[str],
    char_to_idx: Dict[str, int],
    max_length: int = MAX_URL_LENGTH,
) -> np.ndarray:
    """Batch-encode a list of URLs into shape (N, max_length)."""
    if not urls:
        return np.zeros((0, max_length), dtype=np.int32)
    return np.stack([encode_url(u, char_to_idx, max_length) for u in urls], axis=0)


def extract_lexical_signals(url: str) -> List[str]:
    """
    Produce human-readable lexical indicators alongside CNN probabilities
    so security analysts and Gmail users know *why* a URL was flagged.
    """
    normalized = normalize_url(url)
    if not normalized:
        return ["Empty or malformed URL"]

    signals: List[str] = []
    parts = urlsplit(normalized)
    host = parts.netloc.split("@")[-1].split(":")[0]
    tld = host.rsplit(".", 1)[-1] if "." in host else ""

    if parts.scheme == "http":
        signals.append("Unencrypted HTTP transport (no TLS)")
    if "@" in parts.netloc:
        signals.append("Contains '@' credential/redirect separator in authority")
    if IPV4_HOST_RE.match(host):
        signals.append("Raw IPv4 address used instead of registered domain")
    if "xn--" in url.lower() or any(ord(c) > 127 for c in host):
        signals.append("Internationalized/Punycode characters detected in hostname")
    if tld in SUSPICIOUS_TLDS:
        signals.append(f"High-risk or frequently abused TLD (.{tld})")
    if host.count(".") >= 3:
        signals.append(f"Excessive subdomain nesting ({host.count('.') + 1} labels)")
    if "-" in host and host.count("-") >= 2:
        signals.append("Multi-hyphenated domain structure common in spoofed hosts")
    if len(normalized) > 95:
        signals.append(f"Abnormally long URL ({len(normalized)} characters)")
    if HEX_RUN_RE.search(parts.path + "?" + parts.query):
        signals.append("Long hexadecimal or encoded token sequence in path/query")

    lowered = normalized.lower()
    matched_keywords = [kw for kw in PHISHING_KEYWORDS if kw in lowered]
    matched_brands = [b for b in BRAND_IMPERSONATION_TOKENS if b in host]
    if matched_brands and (host.count("-") >= 1 or tld in SUSPICIOUS_TLDS or host.count(".") >= 2):
        signals.append(
            f"Brand keyword ({', '.join(matched_brands[:2])}) combined with non-canonical domain structure"
        )
    elif matched_keywords:
        signals.append(f"Sensitive action keywords present ({', '.join(matched_keywords[:3])})")

    if not signals:
        signals.append("Clean domain structure and standard lexical character distribution")

    return signals
