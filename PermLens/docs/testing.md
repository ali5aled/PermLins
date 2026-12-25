# Validation

Install the dev extra in a virtual environment. Run from the repository root.

```bash
python -m compileall -q src
pytest -q -rs
pytest --cov=permlens --cov-report=
coverage report --include="*/permissions.py,*/authorization.py,*/acl.py" --fail-under=90
ruff check .
ruff format --check .
mypy src
python -m build
python scripts/profile_core.py
```

Portable tests substitute NSS, process IDs, OS check support and descriptor operations. The mode oracle decomposes four formatted octal digits for all 4096 values. ACL tests exercise precedence, malformed records, named entries, masks and separate group grants. Regression tests verify parsing, type safety, class selection, groups, identity semantics, link exclusion, tri-state handling, field contracts, low modes, roots, boundaries, path rejection, disappearing files, synthetic IDs, example consistency, budgets and escaped streams.

Linux fixture tests require ordinary non-capable credentials and writable /dev/shm verified as tmpfs by mount ID. They create a private temporary directory and never change permissions outside it. ACL setup is skipped when unavailable. Native cases include hidden names, hard links, socket and FIFO, link cycles and escapes, disappearance, traversal restrictions, depth, limits and reporting. Execute-only and read-only directories exercise different errors. A noexec mount can deny execution despite set mode bits. Distinct real identities and namespace policies need separate authorized isolation.

Review skips as well as the exit status. CI runs on Linux for Python 3.10–3.14 when enabled by the maintainer. No remote workflow was triggered locally. The timing script measures only synthetic CPU calculations.
