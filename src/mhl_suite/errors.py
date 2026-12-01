"""
The suite's one error type.

Every engine failure a CLI renders travels as an MhlError, carrying the two
things the tools need of it: the exit code to end with, and the pieces of the
one error line the suite writes to stderr -

    Error: '<subject>' <message>
      <hint>

The quoting of the subject and the indentation of the hint belong to this class,
never to the raise site, so the line reads the same wherever it comes from.
`subject` is whatever the error is about. The message and the hint are one line
each unless given as their lines, and every line is printed with its control
characters escaped (osutils.escape_control): a line break in a name the error
quotes is never the error's own.

Subclasses live in the module that raises them, and exist only where a caller
dispatches on the kind: the history-integrity errors, whose pinned 3x codes are
part of the tool's contract, and the classic parser's failures, which verify
presents each its own way. They set `code` and compose the message; the CLI
catches the base and never enumerates them.
"""

from typing import TYPE_CHECKING

from mhl_suite._exit_codes import ExitCode
from mhl_suite.osutils import escape_control

if TYPE_CHECKING:
    from collections.abc import Sequence

__all__ = ["ExitCode", "MhlError"]


def _lines(text: "str | Sequence[str]") -> str:
    """`text`, one line or its lines, joined with each line escaped."""
    return "\n".join(escape_control(line) for line in ([text] if isinstance(text, str) else text))


class MhlError(Exception):
    """One engine failure, ready for the terminal."""

    code: ExitCode = ExitCode.USAGE

    def __init__(
        self,
        message: "str | Sequence[str]",
        *,
        subject: "object | None" = None,
        hint: "str | Sequence[str] | None" = None,
        code: "ExitCode | None" = None,
    ) -> None:
        self.message = _lines(message)
        super().__init__(self.message)
        self.subject = None if subject is None else str(subject)
        self.hint = None if hint is None else _lines(hint)
        if code is not None:
            self.code = code

    def __str__(self) -> str:
        first, *more = self.message.split("\n")
        if self.subject is not None:
            first = f"'{escape_control(self.subject)}' {first}"
        lines = [first, *(f"       {line}" for line in more)]
        if self.hint:
            lines.extend(f"  {line}" for line in self.hint.split("\n"))
        return "\n".join(lines)
