# lop — List Open Ports

A small macOS CLI that lists open TCP/UDP ports, the process that owns each
port (including its effective UID/GID, resolved account names, and path), and
the clients connected to it.

`lop.swift` talks to macOS libproc through the `Darwin` module and resolves
account names with libc's `user_from_uid` / `group_from_gid` (`pwcache(3)`).
`Info.plist` carries the version.

## Why lop?

Several tools show you part of the picture: `netstat` shows network
connections, `lsof` lists open sockets, and `ps` tells you about processes. But
none of them gives you all of it, so answering "what is listening on this port,
which process owns it, who is connected, and as which user and group?" means
running several commands and stitching their output together.

`lop` is a convenience: it combines that information into one command and
prints exactly the output I want, one row per open port.

## Install

```sh
brew install natritmeyer/tap/lop
```

## Run

```sh
$ lop
```

Run it as your normal user to list the ports owned by your own processes; no
elevated privileges are required.

For the full picture, including ports owned by system daemons and other users:

```sh
$ sudo lop
```

`sudo` is needed to see ports owned by system daemons and other users.
Without it, `lop` shows only the current user's processes; when stderr is a
terminal it also prints a warning.

## Output

One row per open port, sorted by port number ascending:

```
PORT   TYPE  PROTO  STATE   LOCAL            PID    PPID   NAME    USER       GROUP       PATH                     CLIENTS
-----  ----  -----  ------  ---------------  -----  -----  ------  ---------  ----------  -----------------------  -------------------
22     TCP   IPv4   LISTEN  *:22             612    1      sshd    0 (root)   0 (wheel)   /usr/sbin/sshd           -
443    TCP   IPv6   LISTEN  *:443            710    1      nginx   501 (nat)  20 (staff)  /opt/homebrew/bin/nginx  [::1]:53709
54321  TCP   IPv4   LISTEN  127.0.0.1:54321  16506  16500  Python  501 (nat)  20 (staff)  .../MacOS/Python         127.0.0.1:53708
54323  UDP   IPv4   -       127.0.0.1:54323  16506  16500  Python  501 (nat)  20 (staff)  .../MacOS/Python         -
```

| Column    | Meaning                                                       |
| --------- | ------------------------------------------------------------- |
| `PORT`    | Local port number (ascending)                                 |
| `TYPE`    | Transport: `TCP` or `UDP`                                     |
| `PROTO`   | IP version: `IPv4` or `IPv6`                                  |
| `STATE`   | TCP socket state (`LISTEN`, `ESTABLISHED`, …), `-` for UDP    |
| `LOCAL`   | Local bind address and port; `*` means all interfaces         |
| `PID`     | Process ID holding the port                                   |
| `PPID`    | Parent process ID                                             |
| `NAME`    | Process name                                                  |
| `USER`    | Effective user ID and name, e.g. `501 (nat)`                  |
| `GROUP`   | Effective group ID and name, e.g. `20 (staff)`                |
| `PATH`    | Full path to the process executable                           |
| `CLIENTS` | Remote `address:port` of peers connected to this port, or `-` |

## Semantics

- **TCP**: a port is listed when a socket is in the `LISTEN` state.
  Accepted sockets (`ESTABLISHED`, `CLOSE_WAIT`, etc.) are matched back to the
  listening port by local port, so clients are shown even when a worker process
  accepted the connection. The `STATE` column accordingly reads `LISTEN` for
  every listed TCP port.
- **UDP**: a port is listed when a socket is bound and _not_ connected.
  Connected UDP sockets are treated as peers and shown in the `CLIENTS` column
  of the matching bound port.
- A process bound to a concrete local address only shows peers that arrived on
  that address; a wildcard (`0.0.0.0` / `::`) listener shows all of them.
- Dual-stack IPv6 sockets report IPv4 peers as IPv4-mapped addresses; `lop`
  displays those peers as plain IPv4 (for example `127.0.0.1:53860`).
- `USER` and `GROUP` are the process's effective UID/GID (`pbi_uid` and
  `pbi_gid`) as reported by libproc, with names resolved through libc's
  `user_from_uid` / `group_from_gid`. If an ID cannot be resolved, only the
  numeric ID is shown.

## Requirements

- macOS
- Xcode or the Command Line Tools (for `swiftc`)

## Make targets

| Target        | Action                                                          |
| ------------- | --------------------------------------------------------------- |
| `all`/`build` | Build the release binary (`./lop`)                              |
| `release`     | Build the release binary                                        |
| `debug`       | Build a debug binary                                            |
| `universal`   | Build a universal `arm64` + `x86_64` binary                     |
| `run`         | Build and run                                                   |
| `clean`       | Remove build outputs, `.DS_Store`, and stray compiler artifacts |

## License

MIT — see [LICENSE](LICENSE).
