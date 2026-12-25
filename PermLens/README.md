# PermLens

**Understand Linux permissions, not just list them.**

PermLens explains the permissions of explicitly selected Linux filesystem objects for the calling process. It separates the applicable mode class, optional POSIX ACL calculations, OS access observations and conditional operation assessments. A writable file can live in a directory where its name cannot be removed. A group member can have fewer permissions as the owner. The report shows the evidence behind both distinctions.

This development preview focuses on authorization. It does not search for exploits, run discovered files or depend on an LLM. Students can follow individual decisions, administrators and security engineers can audit a scoped tree, and detection engineers can ingest structured events.

**Status** — portable tests run on Windows. Native Linux integration, contributor checks and licensing remain open. See [development status](docs/status.md). No release has been published.

## Installation

Target Linux with Python 3.10+, a mounted procfs and ordinary user credentials. The runtime uses the standard library. Use a virtual environment from the repository root.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
permlens --version
python -m permlens doctor
```

## Quick start

These Linux examples are illustrative. Substitute paths you are authorized to inspect.

```bash
permlens identity
permlens inspect --path /tmp/permission_lab/example.txt
permlens explain --path /tmp/permission_lab/example.txt --extended
permlens scan --path /tmp/permission_lab --format json
permlens scan --path /tmp/permission_lab --recursive --max-depth 5 --format ndjson
```

| Command | Scope and options |
| --- | --- |
| `doctor` | Platform and Python API support. Works on Windows for diagnostics. |
| `identity` | Calling process IDs, groups, effective capability mask and context where available |
| `users`, `groups` | NSS account projections or explicit and primary membership lists |
| `inspect`, `explain` | One absolute `--path`. Explain selects verbose text. |
| `scan` | Repeat `--path` for independent roots. Default depth 1. `--recursive` defaults to 3. `--max-depth 0` inspects roots only. Maximum 128. |

All subcommands accept `--format text|json|ndjson`, `--no-color` and `-v` or `--verbose` for object detail in text. Use `--help` at either level and `--version` at the top level. File commands accept `--extended` for experimental ACL, attribute, capability and SELinux metadata.

Scan accepts `--max-objects` (10000), `--deadline` (60 seconds, cooperative), repeated exact absolute `--exclude` subtrees, numeric `--owner` and `--group`, `--progress` on stderr every 100 emitted objects, and `--type` with regular_file, directory, symlink, fifo, socket, block_device, character_device or unknown. Filters retain roots and permit descent through filtered directories. Exclusions prune. Roots must use canonical lexical components without trailing slash except for / itself. Limits apply across roots and can truncate later roots. No implicit root is scanned.

## Reading results

Interactive scans highlight directories in blue, granted OS checks in green, denials in red, unknowns in magenta and special flags in amber. BASIC shows selected mode bits and OS shows access observations. Mount restrictions appear on root rows. Use --verbose for detailed evidence. Set NO_COLOR or pass --no-color to disable styling. Redirected output is plain.

Illustrative compact scan excerpt with unavailable OS checks.

~~~text
MODE        OCT   CLASS  BASIC  OS   OWNER:GROUP  PATH
----r-----  0040  group  r--    ???  10:20  /lab/a
~~~

Save reports outside the audited tree. Shell redirection replaces existing files.

~~~bash
permlens scan --path "$LAB" --format json > report.json
permlens scan --path "$LAB" --format ndjson > report.ndjson
permlens scan --path "$LAB" --verbose > report.txt
~~~

Corresponding illustrative JSON fields, excerpted from an object record.

```json
{"uid":10,"gid":20,"octal":"0040","basic_class":"group",
 "basic":{"read":true,"write":false,"execute":false}}
```

Allowed and denied describe a check or a known blocking prerequisite. Conditional means further requirements remain. Unknown indicates insufficient evidence. Not applicable excludes irrelevant checks such as target access on a symlink. Check the method, reason and limitations before acting. [Schema and exit codes](docs/schema.md).

## Design

```mermaid
flowchart LR
  CLI --> Scope --> Walker
  Identity --> Assessment
  Walker --> Assessment
  ACL --> Assessment
  Assessment --> Reports
```

[Architecture](docs/architecture.md) · [Permission model and references](docs/permission-model.md) · [Threat model](docs/threat-model.md) · [Limitations](docs/limitations.md)

The scanner uses metadata and operating-system checks. It never attempts a modification or opens discovered files for contents. It makes no application network requests. Host identity services and remote filesystems may themselves use the network. Treat reports as sensitive. Mount IDs constrain descent, and concurrent changes can invalidate results.

## Development

```bash
python -m pip install -e '.[dev]'
pytest -q -rs
ruff check .
ruff format --check .
mypy src
python -m build
```

See [testing](docs/testing.md), [roadmap](docs/roadmap.md), [contributions](CONTRIBUTING.md) and [private disclosure](SECURITY.md). MIT is proposed. No copyright holder or license has been finalized.
