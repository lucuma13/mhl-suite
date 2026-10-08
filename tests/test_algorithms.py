"""
The hash-algorithm registry (mhl_suite.algorithms): the classic xxHash matching
rules (endianness and legacy-decimal shapes) that decide whether a stored value
accepts a computed digest.

These test algorithms in isolation - the endianness rules are also driven
end-to-end through verify_classic in test_classic_verify.
"""

import pytest
import xxhash

from mhl_suite import algorithms
from mhl_suite.algorithms import asc_canonical_name, classic_seal_algorithm, classic_seal_tag


def _le_hex(value: int, nbytes: int) -> str:
    """Little-endian hex of an integer - the byte order some xxHash tags record."""
    return value.to_bytes(nbytes, "little").hex()


class TestClassicSealKeys:
    """Every accepted classic seal spelling resolves to a canonical name, a
    manifest tag and an algorithm - the lookups share the alias keyset, so no
    spelling (e.g. xxh64) can pass CLI validation and then fail at hash time."""

    @pytest.mark.parametrize("key", [*algorithms.CLASSIC_NAMES, "xxhash", "xxhash64", "xxhash64be", "XXH64"])
    def test_key_resolves_to_name_tag_and_algorithm(self, key):
        assert algorithms.classic_canonical_name(key) in algorithms.CLASSIC_NAMES
        assert classic_seal_tag(key.lower()) in algorithms.CLASSIC_TAGS
        assert classic_seal_algorithm(key.lower()).name in algorithms.ALGORITHMS

    @pytest.mark.parametrize("key", ["sha256", "xxh128", "null", "all", ""])
    def test_unknown_spelling_resolves_to_none(self, key):
        assert algorithms.classic_canonical_name(key) is None


class TestAscCanonicalName:
    """
    asc_canonical_name maps CLI spellings onto the closed XSD set: canonical
    names pass through, unambiguous aliases (classic tags, xxHash library names)
    collapse, anything else - including the ambiguous bare "xxhash" and the
    ASC-unrepresentable xxh32 - is None.
    """

    @pytest.mark.parametrize("name", sorted(algorithms.ASC_FORMATS))
    def test_canonical_passes_through(self, name):
        assert asc_canonical_name(name) == name
        assert asc_canonical_name(name.upper()) == name

    @pytest.mark.parametrize(
        ("alias", "canonical"),
        [
            ("xxhash64", "xxh64"),
            ("xxhash64be", "xxh64"),
            ("XXHash64", "xxh64"),
            ("xxhash3", "xxh3"),
            ("xxh3_64", "xxh3"),
            ("xxhash128", "xxh128"),
            ("xxh3_128", "xxh128"),
            ("sha-1", "sha1"),
            ("c4id", "c4"),
        ],
    )
    def test_alias_resolves(self, alias, canonical):
        assert asc_canonical_name(alias) == canonical

    @pytest.mark.parametrize("name", ["xxhash", "xxh32", "sha256", ""])
    def test_unknown_or_ambiguous_is_none(self, name):
        assert asc_canonical_name(name) is None


class TestClassicXxhashEndianness:
    """classic_check absorbs classic MHL's xxHash byte-order shapes: xxhash64be
    is strict big-endian, while xxhash64 accepts either order."""

    content = b"endianness unit"
    be = xxhash.xxh64(content).hexdigest()
    le = _le_hex(xxhash.xxh64(content).intdigest(), 8)
    numeric_only = ("0" + be, "0x" + be, be[:8] + "_" + be[8:], "+" + be)

    @staticmethod
    def _check(tag: str, stored: str) -> algorithms.HashCheck:
        check = algorithms.classic_check(tag, stored)
        assert check is not None
        return check

    def test_xxhash64be_is_strict_big_endian(self):
        check = self._check("xxhash64be", self.be)
        assert check.matches(self.be) is True
        assert check.matches(self.be.upper()) is True
        assert check.matches(self.le) is False
        for stored in self.numeric_only:
            assert self._check("xxhash64be", stored).matches(self.be) is False, stored

    def test_xxhash64_accepts_either_order(self):
        either = self._check("xxhash64", self.be)
        swapped = self._check("xxhash64", self.le)
        assert either.matches(self.be) is True
        assert either.matches(self.be.upper()) is True
        assert swapped.matches(self.be) is True
        for stored in self.numeric_only:
            assert self._check("xxhash64", stored).matches(self.be) is False, stored


class TestMatchesDecimal:
    """The legacy decimal <xxhash> rule: a decimal stored value is compared
    numerically against the computed hex digest. A non-numeric value is not
    decimal, so it gets the XXH64 hex rule and fails to match rather than
    raising."""

    def test_compares_decimal_string_to_hex_digest(self):
        check = algorithms.classic_check("xxhash", "42")
        assert check is not None
        assert check.algorithm.name == "xxh32"
        assert check.matches(format(42, "08x")) is True
        assert check.matches(format(41, "08x")) is False
        non_numeric = algorithms.classic_check("xxhash", "not-a-number")
        assert non_numeric is not None
        assert non_numeric.algorithm.name == "xxh64"
        assert non_numeric.matches("2a") is False
