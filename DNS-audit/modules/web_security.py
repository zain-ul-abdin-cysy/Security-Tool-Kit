"""Minimal safe HTTP GET helper used by redirect_checks."""

import requests

from config import (
    REDIRECT_CONNECT_TIMEOUT, REDIRECT_READ_TIMEOUT,
    REDIRECT_MAX_BODY_BYTES, HTTP_USER_AGENT,
)
from utils.logger import get_logger
from utils.validators import assert_safe_for_fetch, ValidationError

log = get_logger("web_security")


class UnsafeFetchError(Exception):
    pass


def safe_get(url: str, allow_redirects: bool = False,
             extra_headers: dict | None = None) -> requests.Response:
    """Fetch a single URL with SSRF guard. Does not follow redirects by default."""
    try:
        assert_safe_for_fetch(url)
    except ValidationError as exc:
        raise UnsafeFetchError(str(exc)) from exc

    headers = {"User-Agent": HTTP_USER_AGENT}
    if extra_headers:
        headers.update(extra_headers)

    sess = requests.Session()
    sess.trust_env = False
    try:
        resp = sess.get(
            url,
            headers=headers,
            timeout=(REDIRECT_CONNECT_TIMEOUT, REDIRECT_READ_TIMEOUT),
            allow_redirects=allow_redirects,
            verify=True,
            stream=True,
        )
        
        body = b""
        for chunk in resp.iter_content(chunk_size=8192):
            body += chunk
            if len(body) >= REDIRECT_MAX_BODY_BYTES:
                break
                
        resp._content = body  # noqa: SLF001
        resp._content_consumed = True  # noqa: SLF001
        
        # FIX B7: Explicitly close the connection
        resp.close()
        
        return resp
    finally:
        sess.close()