# PermLens contributor instructions

Read docs/status.md and docs/threat-model.md first. Keep runtime dependencies standard-library only. Preserve explicit paths, no-follow traversal, mount checks, numeric permission arithmetic and typed decision states. Never attempt a mutation or execute a discovered path to test authorization. No network clients in audit code.

Run the checks in docs/testing.md. Use deterministic mocks on Windows. Linux permission fixtures belong exclusively in private native temporary directories. Record skipped cases and unresolved risks. Keep public examples synthetic. Update schema documentation and regression tests together. Do not publish or finalize a license without maintainer approval.
