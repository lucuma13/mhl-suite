"""
The one ordering the suite imposes on manifest and report entries.

The order we pick is:

    Alpha/                  at every level, subdirectories first, each one
    Alpha/sub/              immediately followed by its whole subtree, then
    Alpha/sub/deep.mov      that level's own files
    Alpha/a1.mov
    Alpha/a2.mov
    Bravo/
    Bravo/b1.mov
    notes.txt

It falls out of a key on the path alone, so callers keep walking the tree
however suits them (classic streams a flat file list, ASC MHL builds a tree for
its directory hashes) and simply sort the materialised list before hashing -
which keeps hashing order, <hashdate> order and manifest order identical.
"""

import re
import unicodedata
from functools import lru_cache
from typing import Any

import pyuca

_DIGIT_RUN = re.compile(r"(\d+)")


@lru_cache(maxsize=1)
def _collator() -> pyuca.Collator:
    """
    Built lazily: constructing it parses the DUCET table and no `--version`,
    `--help` or argparse error should pay for it.
    """
    return pyuca.Collator()


def _collation_key(text: str) -> tuple[int, ...]:
    """
    Unicode Collation Algorithm key of a whole name, all levels: letters, then
    accents, then case.
    """
    return tuple(_collator().sort_key(text))


def _primary_weights(text: str) -> tuple[int, ...]:
    """
    The primary weights alone - what letters a chunk spells, ignoring accents
    and case. pyuca lays the levels out flat with a 0 between them, so the
    primaries are everything ahead of the first separator.
    """
    key = _collator().sort_key(text)
    return key[: key.index(0)]


@lru_cache(maxsize=1)
def _digit_weight() -> int:
    """
    The primary weight of a decimal digit, the slot a digit run occupies among
    the letters and punctuation around it: after punctuation and before
    letters, as the UCA places digits, so 'a.mov' < 'a2.mov' < 'ab.mov'.
    """
    (weight,) = _primary_weights("0")
    return weight


def _name_key(name: str) -> tuple[tuple[tuple[int, int], ...], tuple[int, ...]]:
    """
    One path component as a flat sequence of units - one per primary weight of
    the text, one per digit run - so digit runs compare numerically ('take2'
    before 'take10', not the codepoint order that puts 'take10' first) and,
    being units in the same sequence as the characters around them, compare
    against those characters where they stand.

    The name is NFC-normalised so a name decomposed by macOS sorts identically
    to the same name composed elsewhere.

    Which chunks are numbers is decided by the split itself - splitting on a
    capture group alternates text and captured digits, so the odd indices are
    the digit runs. Re-testing a chunk with str.isdigit() instead would not
    agree with the regex: it is true of characters \\d never captures ('²', for
    one), and int() then rejects them.
    """
    normalized = unicodedata.normalize("NFC", name)
    units: list[tuple[int, int]] = []
    for index, chunk in enumerate(_DIGIT_RUN.split(normalized)):
        if index % 2:
            units.append((_digit_weight(), int(chunk)))
        else:
            units.extend((weight, 0) for weight in _primary_weights(chunk))
    return (tuple(units), _collation_key(normalized))


def sort_key(path: str, is_dir: bool = False) -> tuple[Any, ...]:
    """
    Sort key for a POSIX relative path, ordering directories ahead of files at
    every level and each directory immediately ahead of its own subtree.

    `is_dir` marks entries that *are* a directory (ASC MHL <directoryhash>
    records). A file's own name ranks after its siblings' directory names; a
    directory's key is a strict prefix of every key beneath it, which is what
    keeps a subtree contiguous under its directory.

    The raw path is appended as a final tiebreaker, because the key ahead of it
    is not injective: numeric chunks make 'take007' and 'take7' equal, and NFC
    makes a composed and a decomposed spelling of the same accented name equal
    (both pairs can coexist in one directory on a case- and
    normalization-preserving volume). Without it their order would fall back to
    readdir order and stop being reproducible.
    """
    components = [c for c in path.split("/") if c]
    last = len(components) - 1
    return (
        tuple((0 if is_dir or i < last else 1, _name_key(c)) for i, c in enumerate(components)),
        path,
    )
