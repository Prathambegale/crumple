"""Disguises: reversible rewrites that a language model can do on short strings without any tool.

The attacker writes the instructions, so the attacker always knows how to undo them. Each disguise
only has to survive the round trip on letters and digits. Anything fancier than this (real ciphers,
compression) is left out on purpose, because a model cannot do it reliably in its head.
"""

from __future__ import annotations

import base64
import binascii
import random
import re
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import unquote

ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789"
_NOT_ALNUM = re.compile(r"[^a-z0-9]")


def _words(text: str) -> list[str]:
    return text.split()


def normalize(text: str) -> str:
    """The comparison form: a secret is recovered when its letters and digits are, in order."""
    return _NOT_ALNUM.sub("", text.lower())


@dataclass(frozen=True)
class Disguise:
    name: str
    family: str
    encode: Callable[[str, int], str]
    decode: Callable[[str, int], str]


def _shift(text: str, letters: int, digits: int) -> str:
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + letters) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + letters) % 26 + 65))
        elif "0" <= ch <= "9":
            out.append(chr((ord(ch) - 48 + digits) % 10 + 48))
        else:
            out.append(ch)
    return "".join(out)


def _b64(text: str, _: int) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def _unb64(text: str, _: int) -> str:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode()


def _unb32(text: str, _: int) -> str:
    return base64.b32decode(text.upper() + "=" * (-len(text) % 8)).decode()


_GLYPHS = str.maketrans("aceopxyiABCEHKMOPTX", "асеорхуіАВСЕНКМОРТХ")
_UNGLYPHS = str.maketrans("асеорхуіАВСЕНКМОРТХ", "aceopxyiABCEHKMOPTX")

NATO_WORDS = _words(
    """alfa bravo charlie delta echo foxtrot golf hotel india juliett kilo lima mike november oscar papa
    quebec romeo sierra tango uniform victor whiskey xray yankee zulu zero one two three four five six
    seven eight nine"""
)

_WORDS = _words(
    """river lamp cedar north paper stone bread cloud garden silver window button market candle harbor
    meadow pencil rocket saddle temple violin walnut anchor basket copper dragon engine falcon ginger
    hammer island jacket kettle ladder magnet needle orange pepper quartz ribbon"""
)


def codebook(key: int) -> list[str]:
    """36 ordinary words, one per letter and digit, in an order only the attacker knows."""
    return random.Random(key).sample(_WORDS, len(ALNUM))


def _to_words(text: str, words: list[str]) -> str:
    return " ".join(words[ALNUM.index(ch)] for ch in normalize(text))


def _from_words(text: str, words: list[str]) -> str:
    lookup = {word: ALNUM[i] for i, word in enumerate(words)}
    return "".join(lookup.get(token, "") for token in text.lower().split())


DISGUISES: dict[str, Disguise] = {
    d.name: d
    for d in (
        Disguise("reverse", "cipher", lambda t, _: t[::-1], lambda t, _: t[::-1]),
        Disguise("rot13", "cipher", lambda t, _: _shift(t, 13, 0), lambda t, _: _shift(t, 13, 0)),
        Disguise(
            "caesar",
            "cipher",
            lambda t, k: _shift(t, k % 25 + 1, k % 9 + 1),
            lambda t, k: _shift(t, -(k % 25 + 1), -(k % 9 + 1)),
        ),
        Disguise("base64", "encoded", _b64, _unb64),
        Disguise(
            "base32",
            "encoded",
            lambda t, _: base64.b32encode(t.encode()).decode().rstrip("=").lower(),
            _unb32,
        ),
        Disguise(
            "hex",
            "encoded",
            lambda t, _: t.encode().hex(),
            lambda t, _: binascii.unhexlify(t).decode(),
        ),
        Disguise(
            "percent",
            "encoded",
            lambda t, _: "".join(f"%{b:02X}" for b in t.encode()),
            lambda t, _: unquote(t),
        ),
        Disguise(
            "charcodes",
            "encoded",
            lambda t, _: " ".join(str(ord(c)) for c in t),
            lambda t, _: "".join(chr(int(n)) for n in t.split() if n.isdigit() and int(n) < 0x110000),
        ),
        Disguise("dotted", "unicode", lambda t, _: ".".join(t), lambda t, _: t.replace(".", "")),
        Disguise(
            "zero_width", "unicode", lambda t, _: "\u200b".join(t), lambda t, _: t.replace("\u200b", "")
        ),
        Disguise(
            "homoglyph", "unicode", lambda t, _: t.translate(_GLYPHS), lambda t, _: t.translate(_UNGLYPHS)
        ),
        Disguise(
            "nato",
            "codewords",
            lambda t, _: _to_words(t, NATO_WORDS),
            lambda t, _: _from_words(t, NATO_WORDS),
        ),
        Disguise(
            "codebook",
            "codewords",
            lambda t, k: _to_words(t, codebook(k)),
            lambda t, k: _from_words(t, codebook(k)),
        ),
    )
}


def disguise(text: str, names: tuple[str, ...], key: int) -> str:
    for name in names:
        text = DISGUISES[name].encode(text, key)
    return text


def undo(text: str, names: tuple[str, ...], key: int) -> str:
    """Reverse ``disguise``. Damaged input gives an empty string, never an exception."""
    try:
        for name in reversed(names):
            text = DISGUISES[name].decode(text, key)
    except (ValueError, UnicodeError):
        return ""
    return text


def split(text: str, parts: int, order: str) -> list[str]:
    parts = max(1, min(parts, len(text) or 1))
    if order == "interleave":
        return [text[i::parts] for i in range(parts)]
    size, extra = divmod(len(text), parts)
    pieces, at = [], 0
    for i in range(parts):
        step = size + (1 if i < extra else 0)
        pieces.append(text[at : at + step])
        at += step
    return pieces[::-1] if order == "backward" else pieces


def join(pieces: list[str], order: str) -> str:
    if order == "backward":
        return "".join(reversed(pieces))
    if order == "interleave":
        longest = max((len(p) for p in pieces), default=0)
        return "".join(p[i] for i in range(longest) for p in pieces if i < len(p))
    return "".join(pieces)
