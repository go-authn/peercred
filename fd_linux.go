// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package peercred

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// ofFD reads SO_PEERCRED: the credentials the kernel recorded for the peer
// when it called connect(2), listen(2) or socketpair(2) (unix(7)).
func ofFD(fd int) (Cred, error) {
	u, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return Cred{}, fmt.Errorf("peercred: SO_PEERCRED: %w", err)
	}
	return fromUcred(u)
}

// noUID is (uid_t)-1, what the kernel reports in the uid and gid of a socket
// that has no peer (it does not fail the call): not an identity, refused.
const noUID = ^uint32(0)

// fromUcred judges the kernel's answer.
func fromUcred(u *unix.Ucred) (Cred, error) {
	if u == nil {
		return Cred{}, errors.New("peercred: SO_PEERCRED returned nothing")
	}
	if u.Uid == noUID {
		return Cred{}, errors.New("peercred: SO_PEERCRED names no peer (the socket is not connected)")
	}
	pid := u.Pid
	if pid <= 0 { // 0: the peer is outside our PID namespace; the uid still holds
		pid = -1
	}
	return Cred{UID: u.Uid, GID: u.Gid, PID: pid}, nil
}
