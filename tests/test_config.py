"""Configuration: layers, strict validation, helpers."""

from __future__ import annotations

from pathlib import Path

import pytest

from config_audit.config import (
    deep_merge,
    get_choice,
    get_int,
    get_number,
    get_section,
    get_str_list,
    load_config,
    user_config_path,
)
from config_audit.errors import ConfigError
from tests.conftest import WriteConfig


def test_bundled_defaults() -> None:
    cfg = load_config(search_user_config=False)
    assert cfg.output_dir == Path("reports")
    assert (cfg.log_level, cfg.log_file, cfg.scope) == ("INFO", True, ())
    assert cfg.origins == ("<bundled defaults>",)


def test_user_file_is_merged_over_defaults(write_config: WriteConfig) -> None:
    path = write_config("log_level: debug\nscope: [example.com, ' 10.10.11.0/24 ', example.com]\n")
    cfg = load_config(path)
    assert cfg.log_level == "DEBUG"  # case-insensitive
    assert cfg.scope == ("example.com", "10.10.11.0/24")  # trimmed, de-duplicated
    assert cfg.log_file is True  # untouched keys keep their default
    assert cfg.origins == ("<bundled defaults>", str(path))


def test_user_config_is_found_in_xdg_dir(tmp_path: Path) -> None:
    user_config_path().parent.mkdir(parents=True)
    user_config_path().write_text("log_file: false\n", encoding="utf-8")
    assert user_config_path().is_relative_to(tmp_path)  # the autouse fixture isolates it
    assert load_config().log_file is False
    assert load_config(search_user_config=False).log_file is True


def test_overrides_are_validated_like_the_file() -> None:
    assert load_config(search_user_config=False, overrides={"log_level": "error"}).log_level \
        == "ERROR"
    with pytest.raises(ConfigError, match="'log_level' must be one of"):
        load_config(search_user_config=False, overrides={"log_level": "LOUD"})


def test_empty_file_means_defaults(write_config: WriteConfig) -> None:
    assert load_config(write_config("")).log_level == "INFO"


@pytest.mark.parametrize(("text", "message"), [
    ("log_levle: DEBUG\n", r"Unknown key\(s\) in 'config': log_levle"),
    ("- a\n- b\n", "top level must be a mapping"),
    ("scope: example.com\n", "'scope' must be a list of strings"),
    ("scope: [1, 2]\n", "'scope' must be a list of strings"),
    ("log_file: 'yes'\n", "'log_file' must be true or false"),
    ("output_dir: ''\n", "'output_dir' must be a non-empty string"),
    ("log_level: [x\n", "Invalid YAML"),
])
def test_invalid_config_is_rejected(write_config: WriteConfig, text: str, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        load_config(write_config(text))


def test_missing_config_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="Config file not found"):
        load_config(tmp_path / "nope.yaml")


def test_yaml_is_loaded_safely(write_config: WriteConfig) -> None:
    # yaml.load would build a Python object here; safe_load refuses the tag.
    with pytest.raises(ConfigError, match="Invalid YAML"):
        load_config(write_config("log_level: !!python/object/apply:os.system ['echo hi']\n"))


def test_deep_merge_merges_mappings_and_replaces_lists() -> None:
    base = {"a": {"x": 1, "y": 2}, "l": [1, 2]}
    assert deep_merge(base, {"a": {"y": 3}, "l": [9]}) == {"a": {"x": 1, "y": 3}, "l": [9]}
    assert base == {"a": {"x": 1, "y": 2}, "l": [1, 2]}  # not mutated


def test_section_and_list_helpers() -> None:
    assert get_section({"http": {"timeout": 5}}, "http", "") == {"timeout": 5}
    assert get_section({"http": None}, "http", "") == {}  # "http:" with nothing below
    assert get_str_list({"scope": None}, "scope", "") == []
    with pytest.raises(ConfigError, match="'tls.nmap' must be a mapping"):
        get_section({"nmap": [1]}, "nmap", "tls")


def test_scope_can_be_null(write_config: WriteConfig) -> None:
    assert load_config(write_config("scope:\n")).scope == ()


def test_numeric_and_choice_helpers() -> None:
    assert get_number({"t": 5}, "t", "http", minimum=1) == 5.0
    assert get_int({"n": 3}, "n", "", minimum=1, maximum=5) == 3
    assert get_choice({"e": "NMAP"}, "e", "tls", ("auto", "nmap")) == "nmap"
    with pytest.raises(ConfigError, match=r"'http.t' must be a number >= 1"):
        get_number({"t": 0.5}, "t", "http", minimum=1)
    with pytest.raises(ConfigError, match=r"'n' must be an integer >= 1 and <= 5"):
        get_int({"n": 6}, "n", "", minimum=1, maximum=5)
    with pytest.raises(ConfigError, match="must be an integer"):
        get_int({"n": True}, "n", "", minimum=0)  # bool is an int in Python: rejected
    with pytest.raises(ConfigError, match=r"'tls.e' must be one of auto, nmap"):
        get_choice({"e": "sslscan"}, "e", "tls", ("auto", "nmap"))
    with pytest.raises(ConfigError, match=r"Missing required key 'tls.e'"):
        get_choice({}, "e", "tls", ("auto",))
