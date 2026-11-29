// SPDX-License-Identifier: BSD-3-Clause

//go:build freebsd

package peercred

// peerPID: FreeBSD's LOCAL_PEERCRED carries no pid here.
func peerPID(int) int32 { return -1 }
