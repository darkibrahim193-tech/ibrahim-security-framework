"""Tests for plugin discovery (isf/plugins/__init__.py).

Covers the v5.0.2 fix for silent import failures (H6): a broken
plugin module is logged with its name and error, the rest of the
framework keeps working, and a duplicate slug is reported instead
of silently overwriting the first plugin.

Note on log capture: ``isf.core.logger.setup_logger()`` sets
``propagate = False`` on the "isf" logger, so pytest's ``caplog``
(which listens on the root logger) sees nothing on pytest 8
(Python 3.9, where pytest 9 cannot run). These tests therefore
attach a handler directly to the "isf" logger. Cleanup of the fake
plugins is done in ``finally`` so a failing assert can never leak
a fake tool into the registry tests that run later.
"""

import logging
import sys
import textwrap

import pytest

import isf.plugins as plugins_pkg
from isf.plugins import REGISTRY, discover


@pytest.fixture
def plugin_dir(tmp_path):
    """A throwaway directory holding fake plugin modules."""
    return tmp_path


class _ListHandler(logging.Handler):
    """Collects formatted log messages on the logger it is attached to."""

    def __init__(self, messages):
        super().__init__(level=logging.WARNING)
        self._messages = messages

    def emit(self, record):
        self._messages.append(record.getMessage())


@pytest.fixture
def isf_log_messages():
    """Log messages from the "isf" logger, captured directly on it.

    Attached to the logger itself, so it works whether or not the
    logger propagates to the root logger.
    """
    logger = logging.getLogger("isf")
    messages: list[str] = []
    handler = _ListHandler(messages)
    logger.addHandler(handler)
    old_level = logger.level
    logger.setLevel(logging.WARNING)
    try:
        yield messages
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old_level)


def _write_module(directory, name, source):
    path = directory / "{}.py".format(name)
    path.write_text(textwrap.dedent(source), encoding="utf-8")
    return path


def _discover_from(directory, monkeypatch):
    """Point plugin discovery at ``directory`` instead of isf/plugins."""
    monkeypatch.setattr(plugins_pkg, "__path__", [str(directory)])
    return discover()


def test_discover_logs_broken_plugin_and_continues(plugin_dir, monkeypatch, isf_log_messages):
    _write_module(
        plugin_dir, "broken_plugin",
        """
        raise RuntimeError("boom at import time")
        """,
    )
    _write_module(
        plugin_dir, "good_plugin",
        """
        from isf.plugins import Plugin
        from isf.core.report import ToolResult

        def _run(ctx):
            return ToolResult("good-tool", "Good Tool", "", [], "ok")

        PLUGINS = [Plugin("good-tool", "Good Tool", "Test", "A test tool.", _run, [])]
        """,
    )
    # Make sure the good slug is not already registered from a real plugin.
    assert "good-tool" not in REGISTRY
    try:
        registry = _discover_from(plugin_dir, monkeypatch)
        assert "good-tool" in registry
        assert any(
            "broken_plugin" in message and "RuntimeError" in message
            for message in isf_log_messages
        )
    finally:
        # Cleanup: the test plugin must not leak into other tests.
        REGISTRY.pop("good-tool", None)
        for mod in ("isf.plugins.broken_plugin", "isf.plugins.good_plugin"):
            sys.modules.pop(mod, None)


def test_discover_duplicate_slug_keeps_first(plugin_dir, monkeypatch, isf_log_messages):
    _write_module(
        plugin_dir, "first_plugin",
        """
        from isf.plugins import Plugin
        from isf.core.report import ToolResult

        def _run(ctx):
            return ToolResult("dup-tool", "First Tool", "", [], "first")

        PLUGINS = [Plugin("dup-tool", "First Tool", "Test", "First.", _run, [])]
        """,
    )
    _write_module(
        plugin_dir, "second_plugin",
        """
        from isf.plugins import Plugin
        from isf.core.report import ToolResult

        def _run(ctx):
            return ToolResult("dup-tool", "Second Tool", "", [], "second")

        PLUGINS = [Plugin("dup-tool", "Second Tool", "Test", "Second.", _run, [])]
        """,
    )
    try:
        registry = _discover_from(plugin_dir, monkeypatch)
        assert registry["dup-tool"].name == "First Tool"
        assert any("Duplicate plugin slug" in message for message in isf_log_messages)
    finally:
        REGISTRY.pop("dup-tool", None)
        for mod in ("isf.plugins.first_plugin", "isf.plugins.second_plugin"):
            sys.modules.pop(mod, None)


def test_discover_is_idempotent():
    first = discover()
    second = discover()
    assert first is second
    assert len(first) == 32
