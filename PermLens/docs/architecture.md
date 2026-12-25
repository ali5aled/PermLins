# Architecture

The CLI validates explicit Linux paths before obtaining a process snapshot. Account lookup and mount parsing are separate providers. A sequential descriptor walker yields one observation at a time. Borrowed descriptors expire when iteration advances. Authorization functions separate numeric mode, optional ACL evidence and kernel observations. Report writers consume typed results and never change decisions.

Use root depth zero, one level by default, and global object and time budgets. Deny descent on unknown mount identity. Treat the requested root as the mount baseline. Relative paths, dot segments and symlink ancestors are invalid. Use versioned envelopes for automation. See schema.md for fields and exit codes.
