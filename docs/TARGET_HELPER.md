# Target-side helpers

Status: written and tested on a local fixture. **Not installed anywhere.** Installing a helper on a real host is a separately authorized, human action (ADR 010). The broker has no tool that installs, updates or removes a helper.

Two small Python 3 scripts live in `target/`. They use only the standard library and run with `python3 -I` (isolated mode: no user site packages, no environment-driven imports).

| Helper | Purpose | Key it is bound to |
|---|---|---|
| `piratebrig-observe` | Read-only metrics, registered service state, container summaries, bounded logs, process names with CPU and memory (never command lines) | The observe credential |
| `piratebrig-operate` | Start, stop and restart of allowlisted services and containers | The operate credential, a different key |

Keeping them separate means a read credential cannot perform a write, whatever the broker or an attacker holding that key asks for.

## Protocol

- The broker connects with a dedicated SSH key whose `authorized_keys` entry has a forced command. The helper reads the requested verb from `SSH_ORIGINAL_COMMAND` and accepts only a word from its closed table. Anything else returns `unknown verb` and exit code 2.
- Arguments are one JSON object on a single line of standard input, at most 16 KiB (4 KiB for the operate helper). The helper reads exactly one line and does not wait for the stream to close. Unknown fields are refused.
- Output is one JSON object on standard output with `schema`, `wrapperVersion` and `ok`. Nothing is written to standard error.
- Every subprocess is started with an argument list and an absolute program path. There is no shell. Unit names and container ids are validated by pattern and passed after `--`.
- Exit codes: 0 ok, 2 bad request, 3 unsupported on this host, 4 not found or not allowed, 5 internal failure or timeout.

Schema 1 is the only schema the broker accepts. A helper reporting any other schema is treated as unsupported.

### What leaves the host

`piratebrig-observe` projects `docker inspect` output to these fields only: container id, name, state, health status, image digest, restart count, published ports, start time, and the two Compose identity labels. Environment variables, command lines, other labels, mounts, network addresses and health-check output are not emitted. This is checked by `tests/fixtures/helper_tests.py`.

Log messages are passed through with control characters stripped and length bounded. They remain untrusted text; the broker redacts and labels them, and returns them only when an administrator has enabled that log source.

## Review before installing

Read both scripts in full. They are short for that reason. Things to confirm for your host:

1. `/usr/bin/python3`, `/usr/bin/systemctl`, `/usr/bin/journalctl`, `/usr/bin/date` and `/usr/bin/sudo` exist at those paths, and Docker at `/usr/bin/docker` or `/usr/local/bin/docker`. The helpers do not search `PATH`.
2. The account the key logs in as is unprivileged and is not in the `docker` group unless you intend it to read container state. Membership of the `docker` group is equivalent to root on a rootful daemon. For read-only use this is the largest remaining trust in the design; rootless Docker or a socket proxy narrows it.
3. The helper files are owned by root and not writable by the helper's account.

## Installing (human, on the target)

These are the steps. They are not automated and have not been run on a real host.

```sh
sudo install -o root -g root -m 0755 piratebrig-observe /usr/local/sbin/piratebrig-observe
sudo install -o root -g root -m 0755 piratebrig-operate /usr/local/sbin/piratebrig-operate
sudo useradd --system --create-home --shell /usr/sbin/nologin piratebrig-observe
```

In that account's `~/.ssh/authorized_keys`, one line per key:

```text
command="/usr/bin/python3 -I /usr/local/sbin/piratebrig-observe",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty,no-user-rc ssh-ed25519 AAAA... piratebrig-observe
```

The restriction options matter. A forced command alone does not disable forwarding.

For the operate helper, only if and when writes are wanted:

- Use a second account and a second key, with the same options and `/usr/local/sbin/piratebrig-operate` as the forced command.
- Create `/etc/piratebrig/operate-allow.json`, owned by root, mode 0644, listing exactly the units and full container ids that may be controlled:

  ```json
  {"units": ["nginx.service"], "containers": []}
  ```

  The helper refuses to run if this file is missing, not owned by root, or writable by group or others.
- Grant exactly this in sudoers for that account, one line per verb and unit. Do not use wildcards:

  ```text
  piratebrig-operate ALL=(root) NOPASSWD: /usr/bin/systemctl restart -- nginx.service
  ```

The broker's own policy, plan and approval checks are the primary control. The allowlist and sudoers entries are a second, target-side one that still holds if the broker is compromised.

## Enrolling the host in the broker

1. Read the host's SSH host key fingerprint on the host itself, not over the network you are about to trust: `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256`.
2. Put that fingerprint in a trust profile in the inventory file, and the host's address in `approvedAddresses`. The broker connects only to an approved address and only when the presented host key matches the pin. There is no trust-on-first-use.
3. Register the private key with `piratebrig-admin credential register <ref> ssh-private-key <user> --secret-file <path>`, then delete the file. Never paste a key into a chat.
4. Import the inventory with the resource disabled, check `piratebrig-admin status`, then enable it.

## Tests that exist

| Test | What it shows |
|---|---|
| `tests/fixtures/helper_tests.py` (run in WSL) | Projection omits secrets; validators reject option-like, path-like and command-like input; the real entry point refuses unknown verbs and oversized, malformed or non-UTF-8 requests without a traceback; the operate helper refuses everything without a protected allowlist |
| `SshFixtureTests` | Real SSH.NET transport against an unprivileged sshd on WSL Ubuntu 22.04 with these helpers as forced commands: metrics, services and journal logs work; a wrong host key pin, an unauthorized key, a closed port and a DNS redirect are refused; each key is confined to its own helper; oversized output is rejected |
| `SshProviderParsingTests` | Malformed, truncated, oversized, wrong-schema and wrong-typed helper output is rejected or mapped to "unavailable", never to zero or to success |

| `DockerFixtureTests` | Against a local Docker Engine 20.10.14 with one throwaway container: listing, stats and logs through `piratebrig-observe`; restart, stop and start through `piratebrig-operate` with a temporary root-owned allowlist; refusal of a container the allowlist does not name |

Not tested: service control through `sudo systemctl`; any distribution other than Ubuntu 22.04; other Docker Engine versions; non-systemd hosts.

## The exec helper for SSH connections in strict mode

`target/piratebrig-exec` is a third helper, separate from the two above. It belongs to the **SSH connection type** (a connection with `"mode": "strict"`), not to the managed Linux host type. Status: written and tested on the local fixture; **not installed anywhere**.

### What it is for

In standard mode the broker sends one quoted command string and the host's login shell runs it. The quoting is exact, but the shell is still there: bash reads `~/.bashrc` under sshd, and an allowed command that can write files in the account's home folder can change what a later command does. Strict mode removes the shell. The broker sends the helper's path and one base64 word of JSON (`{"v":1,"argv":[...],"timeoutSeconds":N,"maxBytes":N}`); the helper starts `argv[0]` from the argument list, with no shell anywhere on the path.

What the helper does for every request:

- `argv[0]` must be an absolute path to an executable regular file. No `PATH` search.
- The program gets no standard input (end-of-file at once), the fixed environment `PATH=/usr/bin:/bin`, `LANG`, `LC_ALL`, `HOME=/`, `SHELL=/usr/sbin/nologin`, and `/` as its working directory.
- It runs in its own process group; on timeout, or when it keeps writing after the output limit, the whole group is killed.
- Standard output and standard error are each cut at `maxBytes // 12`, so that the JSON answer fits in `maxBytes` even if every byte needs escaping. The answer says `truncated` when anything was cut.
- Requests with unknown fields, a wrong version, a NUL byte, more than 64 words, a word over 4096 bytes, a timeout outside 1 to 600 or a limit outside 4 KiB to 4 MiB are refused with `{"error":"bad_request"}` and exit code 2.
- As a forced command, it accepts `SSH_ORIGINAL_COMMAND` only in the shape `'<its own path>' '<base64>'`. Another program, another path, a trailing `; id` or extra words are refused.

### What it does not do

It does not decide what may run: the broker does that from the connection's allow and deny rules and the agent's grants, before anything is sent. It makes what the broker approved the thing that executes. It does **not** make a program that runs other programs safe (`sh`, `env`, `xargs`, `find -exec`, `sudo`, interpreters, editors, pagers). A rule that allows one of those still allows anything, in strict mode as in standard mode, and the portal still asks for the acknowledgement. Run it as an unprivileged account. The helper is also not a sandbox: a program it starts can read whatever that account can read.

### Review and install (human, on the target)

Read `target/piratebrig-exec` in full (about 170 lines). Confirm `/usr/bin/python3` exists. Then, as for the other helpers:

```sh
sudo install -o root -g root -m 0755 piratebrig-exec /usr/local/sbin/piratebrig-exec
sudo useradd --system --create-home --shell /bin/sh piratebrig-exec
```

In that account's `~/.ssh/authorized_keys`, a dedicated key with the helper as its forced command:

```text
command="/usr/local/sbin/piratebrig-exec",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty,no-user-rc ssh-ed25519 AAAA... piratebrig-exec
```

With that line the key can do nothing but run the helper, and the helper can do nothing but run one program from an argument list. sshd runs a forced command through the account's login shell (`sh -c`), so the account needs a real shell such as `/bin/sh`, not `nologin`. That shell only ever receives the helper's own path; it never sees agent text. This was not tested on a real host.

In the portal, create an SSH connection with mode "strict" and the helper path (default `/usr/local/sbin/piratebrig-exec`; it must be exactly the path in `command=`). The connection test runs `/usr/bin/printf` through the helper and reports the helper's version. A helper that is missing reports `precondition_failed` with the field `helper`.

In strict mode, raw shell is refused (there is no shell to give it to), and every program must be named by its full path, so allow rules are written against that rendering, for example `/usr/bin/systemctl status [a-z.-]+`.

### Version 2 of the helper (2.1.0, ADR 045)

The same file now also answers version 2 requests, which carry an `op`. Version 1 requests behave as before. The operations:

- `hello`: the helper's version and the SHA-256 of its own file.
- `exec`: as version 1, plus `profile`: `default`, or `kube`, which gives the program the account's own home and `KUBECONFIG` and nothing else (for `kubectl`).
- `sys.resources`: load average, CPU count, memory, swap, filesystems, per-interface counters, uptime and kernel, read from `/proc` and `statvfs`.
- `fs.list`, `fs.stat`, `fs.read`, `fs.create`, `fs.write`, `fs.modify`, `fs.delete`: the file operations of ADR 044, with the broker's entries and never-touch list sent in the request. Paths are validated as bytes, `~` is resolved from the account's own entry (never from `$HOME`), each component is opened with `O_NOFOLLOW` and the action is done on the held descriptor, links, hard-linked files and other devices are refused in entry mode, creation uses `O_EXCL`, and a write goes through a temporary file in the same folder. The write and read floors are fixed in the file and cannot be removed by a request. Error codes are a closed set; anything else from a host is treated by the broker as a rejected response, and for a change as `outcome_unknown`.

The broker embeds the reviewed text and its SHA-256. The connection test sends `hello` and reports `helperReviewed` as `matches`, `differs`, `older` or `unknown`, and `typedOperations` as `ready` or `not_ready`. That makes drift visible; it does not stop it, and a replaced helper could lie about its digest, so keep the file owned by root and unwritable by the SSH account. The portal's Host setup tab (and `admin.ssh.setup`) generates the install steps, including the sudoers lines for the classes that are on. The path examples in `tests/fixtures/fs_paths.json` are read by the broker's tests, the helper's tests and the portal's tests so the three spellings of the path rules cannot drift. Not covered: a bind mount inside an allowed folder, `openat2` (not used yet), and a real busy host.

### Without the helper

Since ADR 048 the helper is a choice, not a requirement for typed operations. A connection that does not use it (`mode: standard` with sections in `viaShell`) runs fixed commands through the account's login shell instead; nothing is installed for the broker's own programs, and the helper's confinement (forced command, held descriptors, real-path checks on the host) does not apply. The helper remains the recommended path for Files and for any account that should be able to do nothing else.

### Tests

| Test | What it shows |
|---|---|
| `SshShellTests`, `SshShellWslTests` | The frame (nonce, noise before the answer, forged and missing markers, exit status), argv rendering and hostile values for systemd, Docker, Kubernetes and system resources through the login shell; the same frame run under real `dash` and `bash` in WSL |
| `SshShellFilesTests`, `SshShellFilesWslTests` | The five file verbs through constant scripts: the frozen script text, hostile paths and content, floors on the real path, link and hard-link refusal, sha256 guard, 6 KiB limit; the scripts run on a synthetic tree in WSL (atomic create, replace keeps the mode, append, rename, delete never recursive, a swapped path refused) |
| `SshShellDescribeTests`, `SshSetupTests` | `ssh_permissions` and `ssh_files` say which transport each operation uses; the setup text for the login shell never handles a password and never adds a forced command |
| `SshStrictModeRuleTests` | Strict mode and helper path are validated; raw shell and relative paths are Blocked even under allow-all; hostile text never appears in the command line, only inside the base64 word; the answer is parsed strictly (extra fields, wrong types, both status and signal, a cut answer are rejected); a missing helper, a timeout and a bad request are told apart |
| `SshStrictModeFixtureTests` | Against the WSL sshd: a corpus of hostile words returns exactly, through both a plain key and the forced-command key; injection attempts create no file; clean environment, working directory and no input; output cap, timeout and process-group kill; missing program, exit code and signal; a forced-command key that is refused for any other command, for another program path, and for trailing commands; the helper run directly refuses 12 malformed requests |

Not tested: a host other than Ubuntu 22.04 on WSL; a login shell other than bash or sh; sshd with `ForceCommand` in `sshd_config` instead of `authorized_keys`.
