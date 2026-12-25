# Wire contract 1.0

JSON stdout consists of one object. NDJSON emits a header, zero or more records and a summary as independent lines. No enclosing array in NDJSON. Require the summary before treating a stream as complete. Ignore additive fields for a compatible major version. Reject unknown major versions. No progress messages on stdout.

| Property | Type and meaning |
| --- | --- |
| schema_version, version, timestamp, command | Strings. Timestamp uses UTC ISO 8601. |
| environment | Platform and boolean support probes. Support does not guarantee a successful call. |
| scope | Null or paths and exclude string arrays, depth and limit integers, seconds number, nullable kind string and numeric owner/group filters, extended boolean |
| identity | Null on unsupported doctor. Otherwise numeric uid, euid, gid, egid, subject, optional saved_uid, saved_gid, fsuid, fsgid, capabilities, nullable username, primary_group and context, supplementary, supplementary_names and applicable_groups arrays. |
| limitations | Array of strings applying to the entire run |
| records | Array of typed records, including errors in encounter order |
| summary | Counts objects, accounts, skipped and errors, plus interrupted boolean |

NDJSON uses record=header with the top-level fields except records and summary. The final record=summary flattens summary fields. Object records have record=object. The fields path, kind, metadata_status, symbolic and octal are strings. Depth, uid, gid, mode including file type, device, inode, links, size and atime_ns, mtime_ns, ctime_ns are integers. Owner and group are nullable names. Linux ctime represents metadata change. Mount is null or an ID number, filesystem string and arrays of recognized options and super_options. Metadata errors emit issues in place of unavailable objects.

Classes maps owner, group and other to read/write/execute booleans. Basic and basic_class are nullable for links. Basic_reason explains selection. Special holds suid, sgid and sticky booleans. Special_meaning and limitations are string arrays. Actual wire keys are lowercase. Extended contains collector status strings, nullable attribute flags, optional capability_hex, selinux, access_acl and default_acl entries (tag, numeric qualifier or null, integer bits), and acl_result as [rule string, bits integer] or null.

Access and operations map operation names to decisions. Each decision carries state (allowed, denied, conditional, unknown or not_applicable), method and reason strings and evidence and limitations arrays of strings. Missing operations are outside the evaluation. A false check cannot diagnose the exact cause. Never coerce state strings to booleans.

Issue records have path, depth, code, reason and nullable errno. Excluded and filtered count as skipped. Filesystem, root, mount, provider and budget events produce partial results. User records carry username, uid, primary_gid, home and shell. Group records carry name, gid, explicit, primary and applies.

Machine output ASCII-escapes non-ASCII characters. Undecodable Linux bytes may be represented by escaped surrogate code points. Preserve them with a surrogate-aware consumer. Text escapes terminal controls.

Exit 0 means completed within requested scope, possibly with unknown observations. Exit 1 indicates partial results or runtime failure. Exit 2 means usage or platform error. Exit 130 means interrupted. Fatal errors before the header and interrupted writes may leave no valid document. Validate exit code and framing before ingestion. Downstream tools must treat names as untrusted data, retain evidence and never execute paths or replace decisions with model output.
