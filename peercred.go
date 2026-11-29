// SPDX-License-Identifier: BSD-3-Clause

// Package peercred says WHO is at the other end of a local connection: the uid,
// gid and pid the kernel recorded for the peer of a unix socket (SO_PEERCRED
// on Linux, LOCAL_PEERCRED and LOCAL_PEERPID on macOS, LOCAL_PEERCRED on
// FreeBSD), and, on Windows, the process and account behind a named pipe's
// client (GetNamedPipeClientProcessId and the token of that process).
//
// The kernel records the credentials when the peer calls connect(2),
// listen(2) or socketpair(2) (unix(7); getpeereid(3): "there is no way for
// either side to influence the credentials returned to its peer"), so a peer
// cannot change them by changing its own uid afterwards.
//
// # Refusal is the default
//
// Every function either names the peer or returns an error; there is no
// "unknown, carry on". A system that cannot answer (ErrUnsupported), a
// connection that is not a unix socket (ErrNotUnix), a kernel answer that is
// malformed, all are errors, and Require turns any of them into ErrDenied. A
// caller that admits a peer only when err == nil && uid matches cannot be
// talked into trusting one it could not identify.
package peercred

import (
	"errors"
	"fmt"
	"net"
)

// Cred is the identity the kernel recorded for the peer of a unix socket.
type Cred struct {
	UID uint32
	GID uint32
	// PID is the peer's process id, or -1 where the system does not report one
	// (FreeBSD, a peer in another PID namespace on Linux). It is for logs only:
	// a pid can be reused once its process exits, so never decide on it.
	PID int32
}

var (
	// ErrUnsupported is returned on a system that cannot name a unix socket's
	// peer. It is never a reason to trust the peer.
	ErrUnsupported = errors.New("peercred: this system does not report a unix socket's peer")
	// ErrNotUnix is returned for a connection that is not a unix socket: only
	// a unix socket has a peer the kernel can name.
	ErrNotUnix = errors.New("peercred: not a unix socket connection")
	// ErrDenied is returned by Require when the peer is not the expected user
	// or could not be identified.
	ErrDenied = errors.New("peercred: peer refused")
)

// Of returns the credentials of the process at the other end of c, which must
// be a *net.UnixConn (what Accept and Dial return for "unix").
func Of(c net.Conn) (Cred, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return Cred{}, fmt.Errorf("%w (%T)", ErrNotUnix, c)
	}
	if uc == nil {
		return Cred{}, fmt.Errorf("%w (nil %T)", ErrNotUnix, c)
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return Cred{}, fmt.Errorf("peercred: %w", err)
	}
	var (
		cred Cred
		serr error
	)
	if err := rc.Control(func(fd uintptr) { cred, serr = ofFD(int(fd)) }); err != nil {
		return Cred{}, fmt.Errorf("peercred: %w", err)
	}
	if serr != nil {
		return Cred{}, serr
	}
	return cred, nil
}

// UID is the user id of the process at the other end of c.
func UID(c net.Conn) (uint32, error) {
	cr, err := Of(c)
	return cr.UID, err
}

// Require returns nil only when the kernel names the peer of c and its uid is
// uid. Every other outcome, including a failed lookup, is an error wrapping
// ErrDenied (and the cause).
func Require(c net.Conn, uid uint32) error {
	cr, err := Of(c)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrDenied, err)
	}
	if cr.UID != uid {
		return fmt.Errorf("%w: the peer runs as uid %d, not %d", ErrDenied, cr.UID, uid)
	}
	return nil
}
