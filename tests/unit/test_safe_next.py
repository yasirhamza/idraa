"""``safe_next`` accepts only a path the browser keeps on this origin.

URL parsers drop tab, LF and CR anywhere in the input, so ``/<tab>/host`` reads
as ``//host`` once it reaches ``window.location.assign``.
"""

from __future__ import annotations

import pytest

from idraa.routes.deps import safe_next


@pytest.mark.parametrize(
    "raw",
    [
        "/\t/evil.example",
        "/\n/evil.example",
        "/\r/evil.example",
        "/\t\\evil.example",
        "/\t\r\n/evil.example",
        "/runs\t",
        "/\x00/evil.example",
        "/\x7f/evil.example",
    ],
)
def test_control_characters_fall_back_to_root(raw: str) -> None:
    assert safe_next(raw) == "/"


@pytest.mark.parametrize(
    "raw", ["//evil.example", "/\\evil.example", "https://evil.example", "", None]
)
def test_other_unsafe_targets_fall_back_to_root(raw: str | None) -> None:
    assert safe_next(raw) == "/"


@pytest.mark.parametrize("raw", ["/", "/runs/1?tab=a&q=x%09y#top", "/scenarios?name=é b"])
def test_local_paths_are_kept(raw: str) -> None:
    assert safe_next(raw) == raw
