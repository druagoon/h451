"""HTTP source fetcher with SHA256 verification and local disk caching."""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.error import URLError
from urllib.request import (
    Request,
    urlopen,
)

if TYPE_CHECKING:
    from pathlib import Path

_SHA256_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")
_USER_AGENT = "h451-rule-builder/0.2"


@dataclass(slots=True, frozen=True)
class FetchedResource:
    """Fetched binary resource and its SHA256 digest."""

    data: bytes
    sha256: str


def _download_bytes(url: str, *, timeout: float = 30.0, retries: int = 3) -> bytes:
    """Download URL bytes with simple exponential backoff retries."""
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        req = Request(url, headers={"User-Agent": _USER_AGENT})
        try:
            with urlopen(req, timeout=timeout) as response:
                return bytes(response.read())
        except (OSError, URLError) as err:
            last_error = err
            if attempt < retries:
                time.sleep(float(attempt))

    raise RuntimeError(f"Failed to download {url} after {retries} attempts: {last_error}") from last_error


def _parse_sha256_sum(text: str, *, url: str) -> str:
    """Extract the 64-character SHA256 hex digest from a checksum file."""
    match = _SHA256_RE.search(text)
    if match is None:
        raise ValueError(f"Could not locate a 64-hex SHA256 digest in {url}")
    return str(match.group(1)).lower()


def fetch_source(
    url: str,
    cache_dir: Path,
    *,
    sha256_url: str | None = None,
    offline: bool = False,
) -> FetchedResource:
    """Fetch a remote source with optional `.sha256sum` verification and caching.

    Args:
        url: Remote HTTP(S) URL.
        cache_dir: Local cache directory.
        sha256_url: Optional checksum URL to verify integrity.
        offline: When `True`, require a cache hit and perform no network calls.

    Returns:
        `FetchedResource` containing raw bytes and lowercase SHA256 hex digest.

    Raises:
        FileNotFoundError: If `offline=True` and the resource is not cached.
        ValueError: If checksum verification fails.
        RuntimeError: If downloading fails after retries.
    """
    cache_key = hashlib.sha256(url.encode("utf-8")).hexdigest()[:16]
    data_cache = cache_dir / f"{cache_key}.bin"
    sha_cache = cache_dir / f"{cache_key}.sha256"

    if offline:
        if not data_cache.is_file():
            raise FileNotFoundError(f"Offline mode enabled but cache missing for {url}: {data_cache}")
        data = data_cache.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        return FetchedResource(data=data, sha256=digest)

    expected_digest: str | None = None
    if sha256_url is not None:
        sum_bytes = _download_bytes(sha256_url)
        expected_digest = _parse_sha256_sum(sum_bytes.decode("utf-8", errors="replace"), url=sha256_url)
        if (
            data_cache.is_file()
            and sha_cache.is_file()
            and sha_cache.read_text(encoding="utf-8").strip() == expected_digest
        ):
            cached = data_cache.read_bytes()
            if hashlib.sha256(cached).hexdigest() == expected_digest:
                return FetchedResource(data=cached, sha256=expected_digest)

    data = _download_bytes(url)
    actual_digest = hashlib.sha256(data).hexdigest()
    if expected_digest is not None and actual_digest != expected_digest:
        raise ValueError(f"SHA256 mismatch for {url}: expected {expected_digest}, got {actual_digest}")

    cache_dir.mkdir(parents=True, exist_ok=True)
    data_cache.write_bytes(data)
    sha_cache.write_text(f"{actual_digest}\n", encoding="utf-8")
    return FetchedResource(data=data, sha256=actual_digest)
