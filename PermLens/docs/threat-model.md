# Threat model

Inspect only trees the operator is authorized to audit. An explicit path is an operator assertion. There is no independent sandbox or allowlist enforcing organizational policy. Run unprivileged. Do not use as a privileged service.

Untrusted names can contain control characters. Reports escape text controls and JSON uses escaped strings. Do not interpolate names into shells. Keep reports, account lists, context strings and filesystem information private. No telemetry, external commands or credential field projections. Python NSS interfaces may internally construct unused password fields. No shadow or credential database queries are performed by PermLens.

Each component is opened relative to a pinned directory using O_PATH and O_NOFOLLOW. Ancestors must be directories. Scandir receives a read-only directory handle. Mount IDs from fdinfo gate descent, including same-device bind mounts. Root selection may explicitly cross mounts. A mount boundary can be opened for metadata identification before being rejected. Special objects are never opened for data. Only process metadata and optional approved xattrs are read. The optional xattr path refers to our own pinned non-link descriptor in trusted procfs.

Concurrent replacement remains possible between access and stat, including replace-and-restore. A changed device, inode or ctime invalidates observations. Open directories can move outside the original lexical tree. Avoid actively hostile or mutable trees. Automounts, remote filesystems and NSS can cause external effects including network traffic. Directory reads may update atime under kernel policy. Require local mounts and local identity services for disconnected deployments.

Tests alone create temporary files, permissions and ACLs. The scanner does not invoke sudo, modify targets, execute discovered files, grant privileges or upload results.
