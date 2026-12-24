# Restricted filesystem executor

M2B adds the Linux-only `agentguard_filesystem` target. A trusted host creates a
`FilesystemExecutor` with an absolute private directory and a list of
`DocumentRegistration` entries, then supplies it to `Gateway`. External callers
use `Gateway::handle`. The executor accepts the existing typed operations and
looks up their exact IDs in its immutable registry. It exposes no listing,
deletion, shell or arbitrary-path operation. A missing entry or file fails closed.
The recording executor remains available in the gateway tests.

## Storage contract

The host provisions existing files and owns the directory and its ancestors.
The directory must be owned by the effective user with mode 0700. Documents must
be regular files owned by that user, mode 0600, with exactly one link, on the
directory's device. The host must prevent other processes from modifying the
directory, its files, mounts or ancestors. Parent directories are traversed
without following symlinks, but their ownership and permissions are a host
responsibility. Do not put protected data on Windows mounts.

IDs use the gateway's exact case-sensitive grammar. Each maps to one unique
lowercase ASCII filename of at most 128 bytes, consisting of an alphanumeric
initial character, zero or more alphanumerics, underscores or hyphens, and
the suffix `.txt`. Duplicate IDs, duplicate names and duplicate underlying
device/inode pairs are rejected at initialization. Existing files are checked
again on access. A write never creates an unregistered or missing document.

The executor holds a directory descriptor with close-on-exec. It uses
`openat`, `fstatat` with `AT_SYMLINK_NOFOLLOW`, `O_NOFOLLOW`,
`O_NONBLOCK` and descriptor `fstat` checks. Nonregular files, links,
incorrect ownership or modes, and oversized files are rejected. Linux
`fstatfs` admits ext-family, XFS, Btrfs, tmpfs and overlayfs magic values.
The host must verify the backing storage is trusted and native Linux,
especially for overlayfs. Filesystem magic alone cannot establish this.
Unsupported filesystems and failed required checks are rejected.

## Content and replacement

Reads are bounded while reading to 65,536 bytes. Both existing content and new
content must be valid UTF-8 without NUL. Invalid existing documents are left
unchanged. Interrupted reads and writes are retried; partial writes are
completed. Errors return sanitized outcomes without paths or OS error text.

Writes create a random, exclusive 0600 temporary file in the same directory,
write all content, sync the file and close it. The target is checked again
before `renameat`. Successful rename is the visibility commit point. The
directory is then synced. A failure before rename reports no effect on the
document. A rename error or subsequent directory-sync error reports an
uncertain outcome. No uncertain operation is retried. Ordinary failures clean
up the temporary name on a best-effort basis. A crash or cleanup error can
leave a temporary file. File and directory sync request persistence from the
filesystem; power-loss behavior depends on the filesystem and storage stack
and has not been crash-tested here.

One executor serializes reads and writes with a mutex. Concurrent writes to the
same document are applied in lock acquisition order, with the last successful
replacement visible. Readers see complete versions. Separate executor
instances do not share the mutex. The host should use one instance per store
and exclude other writers.

## Boundaries and limitations

Descriptor-relative access reduces path and link attacks under the trusted
directory assumptions. A hostile process with directory write access can race
checks or replace files. Privileged host compromise and mount changes are out
of scope. The gateway and executor share a process, so code with direct access
to the executor can bypass logical mediation. M2C verifies selected
cross-UID restrictions on hosted Linux. No fault injection, power-loss testing or exhaustive
concurrency proof is claimed.

## Synthetic demonstration

From the repository root in WSL as `ayush`, build outside OneDrive and run
the demo. It creates and removes isolated synthetic directories under `/tmp`.

```bash
cmake -S . -B /home/ayush/agentguard-build/debug -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build /home/ayush/agentguard-build/debug --parallel 2
/home/ayush/agentguard-build/debug/filesystem_demo
```

The demo generates a credential without printing it. It exercises allowed
reads and writes, denied and approval-required writes, traversal and a
symlink to a separate synthetic file. It checks unchanged denied contents.
See [verification](verification.md#m2b-traceability) for test coverage.
