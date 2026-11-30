"""Tests for main.py: menu structure, dispatch and exit handling."""
import pytest

import main as isf_main


def test_menu_has_20_numbered_entries():
    assert len(isf_main.MENU) == 20
    numbers = [number for number, _, _, _ in isf_main.MENU]
    assert numbers == [f"{i:02d}" for i in range(1, 21)]
    for number, name, category, func in isf_main.MENU:
        assert name
        assert category
        if number == "20":
            assert func is None
        else:
            assert callable(func)


def test_show_menu_renders_all_modules(capsys):
    isf_main.show_menu()
    out = capsys.readouterr().out
    for _, name, _, _ in isf_main.MENU:
        assert name in out
    assert "01" in out
    assert "20" in out


def test_show_menu_narrow_screen(monkeypatch, capsys):
    """The narrow-screen fix: numbers 01-20 must stay visible at 40 cols."""
    monkeypatch.setenv("COLUMNS", "40")
    isf_main.show_menu()
    out = capsys.readouterr().out
    assert "01" in out
    assert "IP Pinger" in out
    assert "20" in out


def test_exit_toolkit_raises_system_exit():
    with pytest.raises(SystemExit):
        isf_main.exit_toolkit()


def test_main_exits_on_choice_20(monkeypatch):
    monkeypatch.setattr(isf_main, "show_banner", lambda: None)
    monkeypatch.setattr(isf_main, "loading_animation", lambda text="": None)
    monkeypatch.setattr("builtins.input", lambda prompt="": "20")
    with pytest.raises(SystemExit):
        isf_main.main()


def test_main_invalid_choice_then_exit(monkeypatch, capsys):
    monkeypatch.setattr(isf_main, "show_banner", lambda: None)
    monkeypatch.setattr(isf_main, "loading_animation", lambda text="": None)
    answers = iter(["99", "20"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    with pytest.raises(SystemExit):
        isf_main.main()
    assert "Invalid choice" in capsys.readouterr().out


def test_main_dispatches_module(monkeypatch):
    monkeypatch.setattr(isf_main, "show_banner", lambda: None)
    monkeypatch.setattr(isf_main, "loading_animation", lambda text="": None)
    called = []
    fake_menu = [
        ("01", "Fake Module", "Test", lambda: called.append(True)),
        ("20", "Exit Toolkit", "System", None),
    ]
    monkeypatch.setattr(isf_main, "MENU", fake_menu)
    answers = iter(["01", "", "20"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    with pytest.raises(SystemExit):
        isf_main.main()
    assert called == [True]
