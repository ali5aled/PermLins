# Reading the evidence

## Process and path

The real IDs describe the caller, effective IDs normally govern authority, and saved IDs allow certain credential transitions. Linux file checks use filesystem IDs and supplementary groups. Compare the four UID and GID columns in [proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html). PermLens accepts filesystem IDs only when the real and effective values agree with the process snapshot. A missing value uses its effective counterpart in the basic calculation. The effective capability mask is a number, not a statement of authority in the relevant user namespace. See [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html).

Numeric credentials are authoritative for comparisons. Resolved names are labels. NSS primary membership and explicit group members can differ from the actual supplementary credentials of a running process. The process context string may represent AppArmor, SELinux or another LSM. It is not interpreted as a policy decision.

Every ancestor on a normal path requires search permission. A descriptor fixes a starting directory, so an observation relative to it can differ from a later lookup of the original full path. See [path_resolution(7)](https://man7.org/linux/man-pages/man7/path_resolution.7.html) and [open(2)](https://man7.org/linux/man-pages/man2/open.2.html).

## Mode and ACL

Each digit is the sum of read 4, write 2 and execute 1. The class is owner first, then a matching group, then other. A matching owner with mode 0077 receives zero basic bits. Mode 0040 selects read for a matching non-owner group member. For symlinks the stored mode is displayed only as metadata. [inode(7)](https://man7.org/linux/man-pages/man7/inode.7.html) and [Python stat](https://docs.python.org/3/library/stat.html) describe file types and bits.

An extended access ACL changes the interpretation of the group triplet, which represents the mask. Match the owner first, then a named user, then matching owning or named groups, then other. The mask limits named users and group entries. A matching entry with insufficient bits cannot fall through to other. PermLens evaluates each single permission independently. A union of individually granted bits never proves a compound request. Default ACLs concern inheritance for new objects. They are not inputs to this existing object's access calculation. See [acl(5)](https://man7.org/linux/man-pages/man5/acl.5.html) and [Linux xattr layout](https://github.com/torvalds/linux/blob/master/include/uapi/linux/posix_acl_xattr.h).

## Observations and operations

[Python os.access](https://docs.python.org/3/library/os.html#os.access) defaults to real IDs. PermLens requires directory-relative, effective-ID and no-follow support. A false result may reflect lookup failure. A successful [access(2)](https://man7.org/linux/man-pages/man2/access.2.html) check cannot guarantee a subsequent operation. The program never uses a positive result to authorize a mutation.

File read and write govern contents. Execution may be restricted by format, policy or mount options. Directory read lists names, search permits resolving known entries, and entry changes generally need both write and search. A sticky directory can also require directory or entry ownership or sufficient capability. An entry rename involves both parents and possibly an existing destination. See [unlink(2)](https://man7.org/linux/man-pages/man2/unlink.2.html) and [rename(2)](https://man7.org/linux/man-pages/man2/rename.2.html).

Changing a mode generally requires ownership or appropriate authority. Owners cannot ordinarily transfer their file to an arbitrary UID. An unprivileged owner can normally select an applicable group. ACL and attribute changes have separate restrictions. See [chmod(2)](https://man7.org/linux/man-pages/man2/chmod.2.html) and [chown(2)](https://man7.org/linux/man-pages/man2/chown.2.html).

Setuid and executable setgid can change execution credentials in eligible cases. Directory setgid influences group inheritance. Mount nosuid, noexec and execution context can prevent effects. Nodev limits device interpretation. Read-only restrictions can arise at mount or filesystem level. See [mountinfo](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html), [execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html) and [statx(2)](https://man7.org/linux/man-pages/man2/statx.2.html).
