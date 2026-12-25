# Development status · 2026-12-25

Development preview 0.1.0.dev0. No public release. Implemented denotes source and portable checks with native or independent validation outstanding.

| Phase | Status | Requirements, files, decisions and validation | Remaining |
| --- | --- | --- | --- |
| 0 | Implemented | Discovered Windows 11, Python 3.13.5, Git 2.50.0. Initialized independent main repository. docs/architecture.md and roadmap.md define contracts. | Requested project root blocked by workspace authority. WSL absent and no Docker or Podman found. |
| 1 | Implemented | pyproject.toml, src/permlens package entry points, config.py, models.py, cli.py, CI workflow. Installed wheel and exercised both entry points. | CI and multi-version checks unexecuted. |
| 2 | Implemented | identity.py, tests/unit/test_identity.py and test_providers.py. Simulated credentials, fallback and account projections passed. | Native snapshot skipped. |
| 3 | Implemented | filesystem.py and tests/regression/test_walk.py. Mocked descriptor, depth, removal, mount and count tests passed. | Live Linux races and permissions pending. |
| 4 | Implemented | permissions.py, authorization.py, test_mode.py, test_permissions.py. Exhaustive 4096 modes and simulated access passed. | Live credential and policy validation pending. |
| 5 | In progress | acl.py and extensions.py. Synthetic parsing and mask cases passed in test_acl.py. | Linux xattrs, statx, labels, namespace and capability interpretation remain experimental. |
| 6 | Implemented | reporting.py and docs/schema.md. test_reports.py verified serialization, interruption, malformed-name escaping, examples and unknown states. | Review native output and independent schema consumers. |
| 7 | Blocked | tests/integration and scripts/profile_core.py. Portable regressions and synthetic timings executed. Read-only review in docs/threat-model.md. | Native tests, profiling, Ruff, mypy and coverage.py pending. |
| 8 | In progress | README, docs, .github, contributor files and installed development wheel. | Native gates, standard build frontend, disclosure channel, ownership and license approval required. |

## Local checks

- Python compileall -q src returned 0. Portable pytest -q -p no:cacheprovider returned 0 with 45 passed, 12 skipped on Windows. No Linux semantics tested against NTFS.
- Supplemental sys.settrace counted executed non-expression AST statement start lines during that test run. Permissions 24/24, authorization 59/59, ACL 42/42. This narrow diagnostic is not coverage.py or branch coverage. The formal 90% CI gate is unverified.
- Ruff check, Ruff format --check, mypy and python -m build each returned 1 because the modules were unavailable. Package index disabled. Cached wheels supplied pytest and setuptools in the isolated environment. No system packages installed.
- The setuptools build_meta attempt returned 1 on a Windows temporary directory permission failure. Calling setuptools.setup with bdist_wheel directly returned 0 with a deprecation warning. Wheel install via pip returned 0 with temporary cleanup warnings. Installed permlens --version printed 0.1.0.dev0 and python -m permlens doctor --format json reported linux_supported false. Both returned 0.
- Local profile returned 0. Five trials of 40960 synthetic mode evaluations each took 0.072–0.092 seconds rounded. No filesystem performance claim.
- No remote, release, credentials, reports or system changes required. MIT recommended pending explicit confirmation. Do not publish this preview.
