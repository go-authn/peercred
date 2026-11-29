// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux && !darwin && !freebsd

package peercred

// ofFD has nothing to ask on this system, and refuses rather than guess:
// credentials that cannot name the peer must not let it in.
func ofFD(int) (Cred, error) { return Cred{}, ErrUnsupported }
