"""
The suite's one error type.

Every engine failure a CLI renders travels as an MhlError, carrying the two
things the tools need of it: the exit code to end with, and the pieces of the
one error line the suite writes to stderr -

    Error: '<subject>' <message>
      <hint>

The quoting of the subject and the indentation of the hint belong to this class,
never to the raise site, so the line reads the same wherever it comes from.
`subject` is whatever the error is about.

Subclasses live in the module that raises them, and exist only where a caller
dispatches on the kind: the history-integrity errors, whose pinned 3x codes are
part of the tool's contract, and the classic parser's failures, which verify
presents each its own way. They set `code` and compose the message; the CLI
catches the base and never enumerates them.
"""

from mhl_suite._exit_codes import ExitCode

__all__ = ["ExitCode", "MhlError"]


class MhlError(Exception):
    """One engine failure, ready for the terminal."""

    code: ExitCode = ExitCode.USAGE

    def __init__(
        self,
        message: str,
        *,
        subject: "object | None" = None,
        hint: "str | None" = None,
        code: "ExitCode | None" = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.subject = None if subject is None else str(subject)
        self.hint = hint
        if code is not None:
            self.code = code

    def __str__(self) -> str:
        line = (self.message if self.subject is None else f"'{self.subject}' {self.message}").replace("\n", "\n       ")
        return f"{line}\n  {self.hint}" if self.hint else line
