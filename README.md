# peercred

Who is at the other end of a local connection? `peercred` asks the kernel and
**refuses when it cannot tell**.

```go
import "github.com/go-authn/peercred"

// Unix socket (Linux, macOS, FreeBSD): the uid, gid and pid recorded when the
// peer connected.
cr, err := peercred.Of(conn) // conn is the *net.UnixConn from Accept or Dial
if err != nil { /* not named: do not serve it */ }

// The common case: admit one user, refuse everything else, lookup failures
// included.
if err := peercred.Require(conn, uint32(os.Getuid())); err != nil { // errors.Is(err, peercred.ErrDenied)
    conn.Close()
}

// Windows named pipe (go-winio listener): the account of the client process.
sid, err := peercred.PipeClientSID(conn)
```

| System | Source | Reports |
|---|---|---|
| Linux | `SO_PEERCRED` ([unix(7)](https://man7.org/linux/man-pages/man7/unix.7.html)) | uid, gid, pid (-1 when the peer is in another PID namespace) |
| macOS | `LOCAL_PEERCRED` + `LOCAL_PEERPID` (getpeereid(3), sys/un.h) | uid, egid, pid |
| FreeBSD | `LOCAL_PEERCRED` | uid, egid; pid -1 |
| Windows | `GetNamedPipeClientProcessId` + the process token ([docs](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeclientprocessid)) | pid, SID (`ClientPID`, `ClientSID`, `PipeClientSID`) |
| anything else | none | `ErrUnsupported` |

## Refusal is the default

* a connection that is not a `*net.UnixConn` is `ErrNotUnix`;
* a system that cannot answer is `ErrUnsupported`, never "trusted";
* a macOS answer with an unknown `xucred` version or no group is refused;
* `Require` wraps every failure, lookup errors included, in `ErrDenied`;
* on Windows a pipe client whose process or token cannot be read is an error,
  never an empty SID, and process 0 is refused.

The pid is for logs: it can be reused after its process exits. Never decide on
it. Credentials are fixed when the peer calls `connect(2)` or `listen(2)`: the
peer cannot change them by changing its uid later (getpeereid(3)).

Pure Go, `CGO_ENABLED=0`, BSD-3-Clause. Tests run on Linux, macOS and Windows
in CI, plus compile checks for the BSDs and the 32-bit and emulated
architectures; `govulncheck` runs on every push.
