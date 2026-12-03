"""HTTP fetch helper — honest UA, timeouts, retries. No scraping theatrics."""
from __future__ import annotations

import time
import urllib.request
import urllib.error

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0 Safari/537.36")


class SourceUnavailable(Exception):
    """Raised when a source cannot be reached — reported, never faked."""


def fetch(url: str, timeout: int = 60, retries: int = 2, sleep: float = 3.0) -> str:
    last = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode("utf-8", "replace")
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as e:
            last = e
            if attempt < retries:
                time.sleep(sleep)
    raise SourceUnavailable(f"{url}: {type(last).__name__} {last}"[:200])
