// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin || freebsd

package peercred

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// xucredVersion is XUCRED_VERSION of sys/ucred.h, the only layout read here.
const xucredVersion = 0

// ofFD reads LOCAL_PEERCRED, what getpeereid(3) is built on: the effective
// credentials the peer had at connect(2) or listen(2).
func ofFD(fd int) (Cred, error) {
	x, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return Cred{}, fmt.Errorf("peercred: LOCAL_PEERCRED: %w", err)
	}
	return fromXucred(x, peerPID(fd))
}

// fromXucred judges the kernel's answer. It is refused when its version is not
// the one this code knows or when it names no group: a half-filled answer is
// not an identity.
func fromXucred(x *unix.Xucred, pid int32) (Cred, error) {
	if x.Version != xucredVersion {
		return Cred{}, fmt.Errorf("peercred: LOCAL_PEERCRED version %d, want %d", x.Version, xucredVersion)
	}
	if x.Ngroups < 1 || int(x.Ngroups) > len(x.Groups) {
		return Cred{}, fmt.Errorf("peercred: LOCAL_PEERCRED reported %d groups", x.Ngroups)
	}
	return Cred{UID: x.Uid, GID: x.Groups[0], PID: pid}, nil
}
