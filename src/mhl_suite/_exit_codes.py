"""
The exit codes the verify engines, the discovery dispatch tables, and the CLIs
share - kept as its own module so the whole exit-code vocabulary is readable in
one place, and because it belongs to the suite as a whole (seal's usage errors
exit in the same numbering space), not to verify alone.

IntEnum (not Enum) so a member IS its int: `sys.exit(ExitCode.HASH_MISMATCH)`
and `report.code == ExitCode.MISSING` both work without `.value`.
"""

from enum import IntEnum


class ExitCode(IntEnum):
    """Canonical verification exit codes, shared by both MHL dialects."""

    # --- success / catch-all -------------------------------------------------
    OK = 0
    ERROR = 1
    USAGE = 2

    # --- 1x: file content disagrees with the manifest ------------------------
    MISSING = 10  # PINNED (ascmhl CompletenessCheckFailedException): referenced files absent
    HASH_MISMATCH = 11  # PINNED (ascmhl VerificationFailedException): recomputed hash differs
    DIRECTORY_HASH_MISMATCH = 12  # PINNED (ascmhl VerificationDirectoriesFailedException)
    SIZE_MISMATCH = 13  # size differs, distinct from a hash failure

    # --- 2x: file-presence anomalies (ASC MHL) -------------------------------
    SINGLE_FILE_NOT_FOUND = 20  # PINNED (ascmhl SingleFileNotFoundException)
    NEW_FILES = 21  # PINNED (ascmhl NewFilesFoundException): files on disk not in the history

    # --- 3x: history & chain integrity (ASC MHL) -----------------------------
    NO_HISTORY = 30  # PINNED (ascmhl NoMHLHistoryException)
    MODIFIED_MANIFEST = 31  # PINNED (ascmhl ModifiedMHLManifestFileException)
    NO_CHAIN = 32  # PINNED (ascmhl NoMHLChainException)
    MISSING_MANIFEST = 33  # PINNED (ascmhl MissingMHLManifestException)
    UNCHAINED_MANIFEST = 34  # a generation file the chain does not list

    # --- 4x: the manifest document itself is invalid -------------------------
    MALFORMED_XML = 40  # manifest is not well-formed / unparsable XML
    SCHEMA_NONCOMPLIANT = 41  # well-formed but fails XSD validation


# The codes that only warn
WARNINGS = frozenset({ExitCode.DIRECTORY_HASH_MISMATCH, ExitCode.NEW_FILES})


class SignalExit(IntEnum):
    """
    The shell's 128+n convention: the status of a process ended by signal n.
    """

    SIGINT = 130  # Ctrl+C
    SIGPIPE = 141  # the reader of the output stopped early: `| head`
    SIGTERM = 143  # kill, a timeout
