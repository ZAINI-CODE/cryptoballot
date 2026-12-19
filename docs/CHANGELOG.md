# Classroom release notes

## Baseline

On Windows with Python 3.12, 34 tests passed and two failed on fixed Unix paths. Console encoding also prevented the original smoke run from printing emoji. With UTF-8, it completed but skipped three controls. The original smoke runner deleted the normal local election file.

## Changes

- Isolated temporary test files, enabled UTF-8 output and made unconsumed button presses fail. Exercised the affected actions in the correct phase.
- Preserved password settings after unlock. Writes use a temporary file and atomic replacement. An unreadable save blocks accidental replacement.
- Separated hosted sessions from optional local storage. Suppressed the demo replacement button when a local election is loaded.
- Rejected empty, duplicate or unknown trustee selections. Previously an empty selection fell back to an automatic quorum.
- Removed a single-value bulk slider edge case. Marked verification sources and cleared stale reports after state changes.
- Added the copy editor, threshold plot, guided election, Markdown quiz, browser stills, CI, Docker and launch scripts.

This is an educational prototype. See [release checks](RELEASE.md) for outstanding verification.
