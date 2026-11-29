// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin

package peercred

import "testing"

// A descriptor the kernel cannot answer for gives -1, never 0 (a real pid).
func TestPeerPIDUnknownIsMinusOne(t *testing.T) {
	if p := peerPID(-1); p != -1 {
		t.Fatalf("peerPID(-1) = %d, want -1", p)
	}
}
