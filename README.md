# rsys

`rsys` is a remote syscall forwarding client/server for Linux. It runs a program locally under `ptrace` and forwards effect-creating syscalls (file and network I/O, readiness, and a few identity/environment helpers) to a remote `rsysd` over TCP, so the program behaves as if it were running on the remote host.

## Build

Requirements: a Linux x86_64 machine with a C toolchain.

```bash
make
```

This produces two binaries in the repository root:
- `rsys`: client (traces a local program and forwards syscalls)
- `rsysd`: server (executes forwarded syscalls)

## Run

Start the server on the remote host:

```bash
./rsysd 5555
```

Run a program via the client (connects to `rsysd` and execs the program locally):

```bash
./rsys 192.0.2.10 5555 ls -la
```

Enable verbose logging:

```bash
./rsys -v 192.0.2.10 5555 curl https://example.com/
```

Expose a local path at a different path for the traced program (repeatable):

```bash
./rsys -m /home/me/project:/mnt/project 192.0.2.10 5555 ls /mnt/project
```

Client options (see `rsys -h` for the authoritative list):
- `-v, --verbose`: verbose logging
- `-m, --mount SRC:DST`: expose local `SRC` at path `DST`
- `-p PORT|LOCAL:REMOTE`: forward a remote listen port to a local port (repeatable).
  With `-p 8080`, a program that binds port 8080 is bound locally on 8080.
  With `-p 9090:8080`, it is bound locally on 9090 while `getsockname` still
  reports 8080.
- `-R, --read-only`: block remote filesystem mutations
- `-e`: use local environment for the traced program
- `-E`: use remote environment for the traced program (default)

Server options:
- `-v`: verbose logging

## Testing

On a Linux x86_64 host:

```bash
make test
```

This starts a local `rsysd`, runs a set of commands natively and through
`rsys`, and compares the results.

## Implemented syscalls

Filesystem: `openat`, `close`, `read`, `write`, `readv`, `writev`, `pread64`,
`pwrite64`, `lseek`, `newfstatat`, `fstat`, `statx`, `getdents64`, `access`,
`faccessat`, `readlinkat`, `unlinkat`, `unlink`, `rmdir`, `mkdirat`, `mkdir`,
`renameat`, `renameat2`, `rename`, `symlinkat`, `symlink`, `linkat`, `link`,
`fchmod`, `fchmodat`, `chmod`, `fchown`, `fchownat`, `chown`, `ftruncate`,
`truncate`, `utimensat`, `chdir`, `fchdir`, `getcwd`, `fsync`, `fdatasync`.

Network: `socket`, `socketpair`, `bind`, `listen`, `accept`, `accept4`,
`connect`, `shutdown`, `getsockname`, `getpeername`, `setsockopt`,
`getsockopt`, `sendto`, `recvfrom`, `sendmsg`, `sendmmsg`, `recvmsg`,
`recvmmsg`, `fcntl`, `epoll_create1`, `epoll_ctl`, `epoll_wait`,
`epoll_pwait`, `poll`, `ppoll`.

Identity: `uname`, `sethostname`, `setdomainname`, `getpid`, `gettid`,
`getppid`, `getpgrp`, `getpgid`, `getsid`.

## Project structure

- `rsys.c`, `rsysd.c`: tiny `main()` wrappers.
- `rsys_protocol.h`: wire protocol framing + integer encoding helpers.
- `rsys_tracee_mem.h`: helpers to read/write tracee memory (`process_vm_*` with `ptrace` fallback).
- `src/rsys/`: client implementation modules (ptrace loop, fd mapping, rpc, env/path/mount/port-forward helpers, etc).
  - `src/rsys/intercept/`: per-domain syscall interception/forwarding code + dispatcher.
- `src/rsysd/`: server implementation modules (dispatch + grouped syscall handlers + server loop).
- `tests/smoke.sh`: end-to-end tests (`make test`).

## Notes

- `rsysd` executes syscalls on behalf of connected clients; it provides no
  authentication. Run it only on trusted networks or restrict access with a
  firewall. Use `-R` on the client to prevent remote filesystem mutations.
- Individual I/O transfers are capped at 1 MiB and protocol frames at 8 MiB.
  Larger transfers are performed as partial operations, matching normal
  short-read/short-write semantics.
- If the connection to `rsysd` is lost, the client stops the tracee instead of
  falling back to executing "remote" syscalls against local placeholder fds.

