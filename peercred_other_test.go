// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux && !darwin && !freebsd

package peercred

import (
	"errors"
	"net"
	"testing"
)

// Where the system cannot name a peer, every answer is a refusal.
func TestUnsupportedRefuses(t *testing.T) {
	if _, err := ofFD(0); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("ofFD: %v, want ErrUnsupported", err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := Require(a, 0); !errors.Is(err, ErrDenied) {
		t.Fatalf("Require: %v, want ErrDenied", err)
	}
}
