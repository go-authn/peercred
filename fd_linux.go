// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package peercred

import (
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
	if u == nil {
		return Cred{}, fmt.Errorf("peercred: SO_PEERCRED returned nothing")
	}
	pid := u.Pid
	if pid <= 0 { // 0: the peer is outside our PID namespace; the uid still holds
		pid = -1
	}
	return Cred{UID: u.Uid, GID: u.Gid, PID: pid}, nil
}
