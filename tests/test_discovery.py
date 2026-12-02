"""Tests for plugin discovery (isf/plugins/__init__.py).

Covers the v5.0.2 fix for silent import failures (H6): a broken
plugin module is logged with its name and error, the rest of the
framework keeps working, and a duplicate slug is reported instead
of silently overwriting the first plugin.
"""

import sys
import textwrap

import pytest

import isf.plugins as plugins_pkg
from isf.plugins import REGISTRY, discover


@pytest.fixture
def plugin_dir(tmp_path):
    """A throwaway directory holding fake plugin modules."""
    return tmp_path


def _write_module(directory, name, source):
    path = directory / "{}.py".format(name)
    path.write_text(textwrap.dedent(source), encoding="utf-8")
    return path


def _discover_from(directory, monkeypatch):
    """Point plugin discovery at ``directory`` instead of isf/plugins."""
    monkeypatch.setattr(plugins_pkg, "__path__", [str(directory)])
    return discover()


def test_discover_logs_broken_plugin_and_continues(plugin_dir, monkeypatch, caplog):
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
    with caplog.at_level("WARNING", logger="isf"):
        registry = _discover_from(plugin_dir, monkeypatch)
    assert "good-tool" in registry
    assert any(
        "broken_plugin" in record.getMessage() and "RuntimeError" in record.getMessage()
        for record in caplog.records
    )
    # Cleanup: the test plugin must not leak into other tests.
    REGISTRY.pop("good-tool", None)
    for mod in ("isf.plugins.broken_plugin", "isf.plugins.good_plugin"):
        sys.modules.pop(mod, None)


def test_discover_duplicate_slug_keeps_first(plugin_dir, monkeypatch, caplog):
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
    with caplog.at_level("WARNING", logger="isf"):
        registry = _discover_from(plugin_dir, monkeypatch)
    assert registry["dup-tool"].name == "First Tool"
    assert any("Duplicate plugin slug" in record.getMessage() for record in caplog.records)
    REGISTRY.pop("dup-tool", None)
    for mod in ("isf.plugins.first_plugin", "isf.plugins.second_plugin"):
        sys.modules.pop(mod, None)


def test_discover_is_idempotent():
    first = discover()
    second = discover()
    assert first is second
    assert len(first) == 25
