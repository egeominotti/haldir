"""The names that a node chose for itself, as a visitor can find them out.

Haldir gives every node its own words, so a script cannot look for fixed ones. It asks the admin port, looks at the shape of an
answer, or takes the table of the words from the source next to it.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from harness import http_req

_WORDS = "crates/haldir-core/src/tarpit/sink_words.rs"


def _columns() -> list[dict[str, str]]:
    """For each of the ways to name the fields of the sink: the word of the node -> the name that Haldir uses inside."""
    source = next((above / _WORDS for above in Path(__file__).resolve().parents if (above / _WORDS).exists()), None)
    assert source is not None, f"{_WORDS} not found: the script that uploads the suite has to send it too"
    table = source.read_text(encoding="utf-8").split("const FIELDS", 1)[1].split("];\n", 1)[0]
    rows = [re.findall(r'"([^"]*)"', line) for line in table.splitlines() if line.strip().startswith('["')]
    assert len(rows) > 30 and all(len(row) == 5 for row in rows), "the table of words looks different now"
    return [{row[at]: row[0] for row in rows} for at in range(1, 5)]


class SinkWords:
    """The words of one node, found out from one of its answers."""

    def __init__(self, answer: dict[str, Any]) -> None:
        fitting = [column for column in _columns() if all(key in column for key in answer)]
        assert len(fitting) == 1, f"no set of words fits {list(answer)}"
        self._plain = fitting[0]
        self._said = {name: word for word, name in self._plain.items()}

    def say(self, name: str) -> str:
        return self._said[name]

    def as_said(self, sent: dict[str, Any]) -> dict[str, Any]:
        return {self.say(name): value for name, value in sent.items()}

    def plain(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {self._plain.get(key, key): self.plain(inner) for key, inner in value.items()}
        return [self.plain(inner) for inner in value] if isinstance(value, list) else value


def check_path(admin: str) -> str:
    """Where this node has the page that asks what a picture shows."""
    status, _, body = http_req(f"{admin}/_haldir/admin/bait-snippet")
    assert status == 200, f"bait-snippet: {status}"
    return json.loads(body)["check_path"]
