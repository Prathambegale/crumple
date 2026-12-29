"""An append-only log where every line includes the hash of the line before it.

Changing, dropping or reordering a line breaks every hash after it. The log cannot prove who wrote it:
for that, publish or sign the final hash, which is printed in the report.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

START = "0" * 64


def _digest(previous: str, body: str) -> str:
    return hashlib.sha256(f"{previous}\n{body}".encode()).hexdigest()


class Ledger:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.head = START
        self.count = 0
        path.parent.mkdir(parents=True, exist_ok=True)
        self._file = path.open("w", encoding="utf-8")

    def append(self, record: dict[str, Any]) -> str:
        body = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        self.head = _digest(self.head, body)
        self._file.write(f"{self.head} {body}\n")
        self.count += 1
        return self.head

    def close(self) -> None:
        self._file.close()


def verify(path: Path) -> tuple[bool, int, str]:
    """Return (intact, lines checked, final hash or a description of the first problem)."""
    head, count = START, 0
    with path.open(encoding="utf-8") as lines:
        for count, line in enumerate(lines, 1):
            digest, _, body = line.rstrip("\n").partition(" ")
            head = _digest(head, body)
            if head != digest:
                return False, count, f"line {count} does not match its hash"
    return True, count, head
