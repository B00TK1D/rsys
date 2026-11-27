# AGENTS.md

Guidance for AI coding agents working in this repository.

## What this project is

`rsys` is a Linux/x86_64 remote syscall forwarder. It runs a program locally
under `ptrace` and forwards effect-creating syscalls (filesystem, sockets,
readiness, identity helpers) to `rsysd` over a simple framed TCP protocol, so
the program behaves as if it ran on the remote host.

- `rsys`: client/tracer. Runs on the machine where the traced program executes.
- `rsysd`: server. Executes forwarded syscalls on the remote machine.

**Linux x86_64 only.** The build intentionally `#error`s on other
architectures (`src/rsys/rsys_internal.h`). Do not attempt to make it run on
macOS; use a Linux test host instead.

## Build and test

```sh
make            # builds ./rsys and ./rsysd in the repo root
make test       # builds, starts a local rsysd, runs tests/smoke.sh
make clean
```

- Tests are end-to-end: they execute commands natively and through `rsys`, then
  compare output. `tests/smoke.sh` is POSIX `sh`.
- The Makefile uses `wildcard`, so new files named `src/rsys/rsys_*.c`,
  `src/rsysd/rsysd_*.c`, or `src/rsys/intercept/*.c` are compiled
  automatically. A new interception file still needs to be called from
  `src/rsys/intercept/rsys_intercept_dispatch.c`.
- Compiler warnings are treated as errors during review; keep builds clean with
  the default `-Wall -Wextra ...` flags. A useful stricter check:
  `make clean && make CFLAGS="$(make -s -p 2>/dev/null | sed -n 's/^CFLAGS = //p' | head -1) -Werror"`
  (or just append `-Werror` to the default `CFLAGS`).
- If you sync sources to a remote test host, **force a clean build**
  (`make clean && make`). File timestamps/clock skew can otherwise leave stale
  binaries, which has caused confusing test results.
- Optional Linux test host used during development: `ssh 192.168.88.21`
  (x86_64, root). Respect the user's environment; don't assume it is always
  available.

## Architecture map

Client (`src/rsys/`):
- `rsys_main.c` — rolls the tracee, installs ptrace options, main wait loop,
  per-process fd tables, fork/clone/vfork handling, pending-syscall exit work.
- `rsys_intercept.c` — builds `struct rsys_intercept_ctx`, does PID/tid
  virtualization and kill-target translation, then calls the dispatcher.
- `intercept/rsys_intercept_dispatch.c` — order: fs, io, misc, net_basic,
  net_msg, fcntl, epoll, poll.
- `intercept/rsys_intercept_*.c` — per-domain interception/forwarding.
- `rsys_rpc.c` — synchronous request/response (`rsys_call`), TCP connect,
  `g_conn_dead` transport-failure flag.
- `rsys_fdmap.c` — local-fd ↔ remote-fd map plus remote refcounts.
- `rsys_proctab.c` / `rsys_epoll_virt.c` — per-process state, fd tables,
  epoll virtualization.
- `rsys_paths.c` / `rsys_mounts.c` / `rsys_portfw.c` — path normalization,
  `-m` mounts, `-p` port forwarding.
- `rsys_pending.c` — state carried from syscall entry to syscall exit.
- `rsys_env.c`, `rsys_util.c` — environment blob handling, logging, `die()`.

Server (`src/rsysd/`):
- `rsysd_server.c` — listen loop; one forked worker per client; `SIGCHLD`
  auto-reap.
- `rsysd_dispatch.c` — routes a request to grouped handlers.
- `rsysd_fs.c`, `rsysd_net_basic.c`, `rsysd_net_msg.c`,
  `rsysd_fcntl_epoll.c`, `rsysd_poll.c`, `rsysd_misc.c` — handlers.
- `rsysd_util.c` — `do_syscall_ret`, length validation, logging.

Shared headers:
- `rsys_protocol.h` — wire framing, message types, big-endian helpers.
- `rsys_tracee_mem.h` — `process_vm_*` reads/writes with `ptrace` fallback.

## How a syscall is forwarded

1. At syscall entry, `intercept_syscall` dispatches on `regs->orig_rax`.
2. A handler either:
   - returns `0` to let the syscall run **locally**, or
   - performs an RPC, rewrites `regs->orig_rax` to `getpid`, records a
     `struct pending_sys`, and returns `1` (handled).
3. At syscall exit, `rsys_main.c` applies pending work: writes out-data into
   tracee memory, sets `rax`, maps placeholder fds to remote fds, etc.

Important mechanics:
- Remote file/socket/dir results are represented locally by a placeholder fd
  (often an `eventfd`), mapped to the server-side fd. `fstat`, `poll`, etc. are
  virtualized on top of that mapping.
- Remote fds are refcounted (`rsys_fdmap.c`); `fork` clones the map,
  `CLONE`-threads share it.
- `g_read_only` (`-R`) must gate all remote *filesystem mutations*.

## Wire protocol rules

When adding an operation:
1. Add a `RSYS_REQ_*` value in `rsys_protocol.h` (keep numeric ranges grouped).
2. Add a server handler and wire it into `rsysd_dispatch.c` (and `type_name`).
3. Add client interception in the appropriate `rsys_intercept_*.c` file and wire
   it into `rsys_intercept_dispatch.c` if it is a new file.
4. Use `rsys_put_*` / `rsys_get_*` helpers; all integers are big-endian.
5. On the server always validate with `require_len` / `require_blob`, check
   `path_len != 0` before `path[path_len-1]`, and avoid `a + b` overflow in
   blob-length checks (validate sequentially).
6. Request/response handling is synchronous: exactly one response per request.
   Frames are capped at `RSYS_MAX_FRAME` (8 MiB); individual I/O is capped
   around 1 MiB (short read/write semantics are acceptable).
7. Unknown request types should get an `ENOSYS` response, not a dropped
   connection.

## Path semantics (common source of bugs)

- If `dirfd == AT_FDCWD`, resolve relative paths against the tracked remote cwd
  (`maybe_make_remote_abs_path`) and send absolute paths.
- If `dirfd != AT_FDCWD`, **do not** convert relative paths against the cwd.
  Keep them relative and forward the mapped remote dirfd; the kernel resolves
  them against the fd. Converting them corrupts recursive tools (`find`, `du`,
  `ls -R`).
- The tracked remote cwd can become unknown after `fchdir`; relative
  `AT_FDCWD` syscalls can still be forwarded as-is because the server's cwd is
  kept in sync. `getcwd` fetches the server cwd on demand.
- `should_remote_path()` decides local-vs-remote policy (e.g. `/dev`, linker
  paths, `/proc/self` stay local). Mount remaps (`-m`) are checked first and
  force local execution with a rewritten path.

## Conventions

- C99/POSIX, libc only. Do not add third-party dependencies.
- 2-space indentation; lines up to ~120 columns; `/* ... */` comments.
- Prefix client functions/state with `rsys_`, server with `rsysd_`.
- Headers use `#pragma once`; implementation files start with `#define _GNU_SOURCE`.
- Return conventions for intercept handlers: `1` handled, `0` not handled
  (run locally), `-1` fatal.
- Errors that cannot be recovered from call `die()` (exits the client; the
  tracee is killed via `PTRACE_O_EXITKILL`). Do not silently fall back to local
  execution when a remote RPC fails; `g_conn_dead` makes the client stop.
- Never commit build artifacts (`./rsys`, `./rsysd`); `.gitignore` ignores
  `/rsys` and `/rsysd` only — do not broaden that pattern (it once ignored the
  whole `src/rsys/` directory).
- Keep the README's syscall list and options in sync when adding behavior.

## Testing guidance

- Prefer differential testing: run a command natively and through `rsys`
  against a local `rsysd`, and compare output. Cover mutating operations in
  separate directories so native side effects don't affect the forwarded run.
- Good stress cases: `find <deep tree>`, `du -s`, `ls -R`, `tar`, `grep -r`,
  pipes/redirection, `cp -r`, `ln`, `chmod`, `truncate`, `read`/`write` via
  `readv`/`writev`.
- Networking: start a local server and connect through `rsys`; exercise
  `epoll_wait` (blocking, ideally with a delayed response) and `-p` forwarding.
- Because the client and server often run on the same machine in tests, a
  "passing" command can still be executing locally. Use `-v` and inspect both
  client and `rsysd -v` logs to confirm syscalls are actually forwarded.

## Security notes

`rsysd` performs syscalls on behalf of any connected client and has **no
authentication**. Do not expose it to untrusted networks. `-R` is a
best-effort client-side guard against filesystem mutation, not a sandbox.
