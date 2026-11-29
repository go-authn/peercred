// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin

package peercred

import "golang.org/x/sys/unix"

// peerPID reads LOCAL_PEERPID (sys/un.h); -1 when the kernel will not say. The
// pid is informational, so a failure here never refuses the peer.
func peerPID(fd int) int32 {
	p, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil || p <= 0 {
		return -1
	}
	return int32(p)
}
