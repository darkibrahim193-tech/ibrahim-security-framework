"""Pytest configuration: make the project root importable.

Shared helpers for the mocked-network tests live here: ``make_ctx``
builds a non-interactive ToolContext, and ``FakeResponse`` stands in
for ``requests.Response`` (including the ``raw`` stream that
``safe_fetch`` reads with a size cap).
"""

import io
import json
import os
import sys
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402
from rich.console import Console  # noqa: E402

from isf.plugins import ToolContext  # noqa: E402


class _FakeRaw:
    """Minimal stand-in for ``urllib3.response.HTTPResponse``."""

    def __init__(self, data: bytes):
        self._data = data

    def read(self, amt=None, decode_content=True):
        if amt is None:
            out, self._data = self._data, b""
            return out
        out, self._data = self._data[:amt], self._data[amt:]
        return out


class FakeResponse:
    """Minimal stand-in for ``requests.Response`` for mocked fetches."""

    def __init__(self, status_code=200, headers=None, text="", url="https://example.com/",
                 reason="OK", json_data=None):
        self.status_code = status_code
        self.headers = dict(headers or {})
        self.url = url
        self.reason = reason
        self._content = text.encode("utf-8") if isinstance(text, str) else text
        self.elapsed = timedelta(milliseconds=42)
        self._json_data = json_data
        self.raw = _FakeRaw(self._content)
        self.closed = False
        self.isf_body_truncated = False

    @property
    def content(self):
        return self._content

    @property
    def text(self):
        return self._content.decode("utf-8", errors="ignore")

    def json(self):
        if self._json_data is not None:
            return self._json_data
        return json.loads(self.text)

    def close(self):
        self.closed = True


def make_ctx(target=None, options=None, timeout=5, threads=4):
    """Build a non-interactive ToolContext with captured console output."""
    console = Console(file=io.StringIO(), force_terminal=False, width=100)
    return ToolContext(
        console=console,
        config={"timeout": timeout, "threads": threads},
        interactive=False,
        target=target,
        options=dict(options or {}),
    )


@pytest.fixture
def ctx():
    """A fresh non-interactive ToolContext for one test."""
    return make_ctx()


@pytest.fixture
def home_dir(tmp_path, monkeypatch):
    """Point HOME at a throwaway directory so tests never touch ~/.isf."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("pathlib.Path.home", classmethod(lambda cls: tmp_path))
    return tmp_path
