# SimpleMail – CS39006 Mini Project 2

## Build

```bash
make
```

Produces two executables: `smserver` and `smclient`.

## Run

**Server:**
```bash
./smserver <port> <userfile>
# e.g.
./smserver 9000 users.txt
```

**Client:**
```bash
./smclient <server_ip> <port>
# e.g.
./smclient 127.0.0.1 9000
```

---

## Design Choices

### Concurrency (Server)

The server uses **`select()`** to multiplex a single listening socket and up to
`MAX_CLIENTS` (64) connected client sockets in one thread. Each connected client
has a `Client` struct that holds its file descriptor, state machine state, a
line-assembly buffer, and all in-progress session data (sender name, recipients,
body accumulation for SMTP2; nonce, auth attempts, authenticated username for SMP).

A **30-second timeout** is enforced for clients that connect but do not send a
`MODE` declaration: every iteration of the `select()` loop checks whether any
`ST_INIT` client has exceeded the deadline.

### Protocol State Machine

Both SMTP2 and SMP are implemented as a single state machine (`process_line`)
switched on the `State` enum. The strict sequencing requirement of SMTP2 (FROM →
TO/… → SUB → BODY → body-lines → dot → delivery) is enforced by transitioning
between states and returning `ERR Bad sequence` for any out-of-order command.

### Line Assembly (Partial Reads)

Because TCP is a stream protocol, a single `recv()` may contain part of a line or
multiple lines. Each `Client` carries a raw byte buffer (`buf`/`buflen`). After
every `recv()`, the buffer is scanned for `\r\n`; each complete line is extracted
and processed, and any leftover bytes remain in the buffer for the next call. This
correctly handles partial reads and multi-line payloads in one call.

### Mailbox File IDs

Each user's mailbox is a directory `mailboxes/<username>/`. Mails are stored as
`<id>.txt` where the ID is a **monotonically increasing integer**. When a new mail
is stored, `next_mail_id()` scans the directory for the highest existing numeric
filename and returns `max + 1`. This means:

- IDs are never reused, even after deletion (deleted file → gap in numbering).
- Concurrent delivery to different users is safe because each user has their own
  directory scan.
- Concurrent delivery to the *same* user from two clients simultaneously could
  theoretically produce a race on ID assignment. Under `select()` single-threaded
  execution this cannot happen; if the server were later extended to
  multi-threading, a per-user mutex would be needed.

### Dot-Stuffing / Byte-Stuffing

- **SMTP2 receive (server):** A body line starting with `.` has its leading `.`
  stripped before appending to the body buffer.
- **SMTP2 send (client):** A body line starting with `.` is prepended with an
  extra `.` before transmission.
- **SMP READ (server):** When sending a mail file, any line beginning with `.` is
  prepended with an extra `.` before transmission.
- **SMP READ (client):** Lines beginning with `.` (but not the lone terminator
  `.`) have the leading `.` stripped when displaying.

### Authentication (SMP)

The DJB2 challenge-response scheme is implemented identically on client and
server. The server generates an 8-character alphanumeric nonce with `rand()` seeded
by `time(NULL)` at startup. The client concatenates `password + nonce`, runs DJB2,
and sends the result as an unsigned decimal integer. The server performs the same
computation with the stored password and compares. The raw password is never sent
over the network.

### Subject Handling

If the client sends `SUB` with no text after it, the subject is stored as the
literal string `(no subject)` as required by the spec.

### Error / Edge Cases Handled

| Scenario | Behaviour |
|---|---|
| Unknown `MODE` | `ERR Unknown mode` |
| `MODE` timeout (30 s) | Server closes connection |
| Out-of-sequence SMTP2 command | `ERR Bad sequence` |
| `TO` for non-existent user | `ERR No such user` (session continues) |
| `BODY` with zero accepted recipients | `ERR No valid recipients` |
| Body exceeds 65 536 bytes | `ERR Body too large`, state reset |
| SMP: unknown command | `ERR Unknown command` |
| SMP: wrong password (≤ 3 times) | `ERR Authentication failed` |
| SMP: 3 failures | `ERR Too many failures`, connection closed |
| READ / DELETE non-existent ID | `ERR No such message` |
| Client-side duplicate recipients | Silently deduplicated |

### Assumptions

1. The server is single-threaded (select-based). All I/O is non-blocking from the
   perspective of fairness, but file I/O (reading/writing mail files) is
   synchronous. For a lab setting with small mailboxes this is acceptable.
2. The userfile is read once at startup; runtime changes are not reflected without
   a restart.
3. Mail files use `\r\n` line endings internally (matching the protocol) so that
   `READ` can send them verbatim without translation.
4. Username comparison is case-insensitive; passwords are case-sensitive (as
   specified).
5. The nonce is generated with `rand()` seeded once at startup. For a production
   system a cryptographically secure RNG would be required.
6. Maximum body size is enforced during accumulation; if the limit is hit the
   current partial body is discarded and the state resets to `ST_SMTP_FROM`.
   The spec says "discard the body and respond with ERR Body too large" — since
   we cannot predict overflow until it happens mid-stream, we error and reset.
