// SPDX-License-Identifier: BSD-3-Clause

//go:build linux

package peercred

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFromUcredJudgesTheAnswer(t *testing.T) {
	cr, err := fromUcred(&unix.Ucred{Pid: 42, Uid: 1000, Gid: 100})
	if err != nil || cr != (Cred{UID: 1000, GID: 100, PID: 42}) {
		t.Fatalf("good answer: %+v, %v", cr, err)
	}
	// Another PID namespace: pid 0, the uid is still the kernel's.
	cr, err = fromUcred(&unix.Ucred{Pid: 0, Uid: 1000, Gid: 100})
	if err != nil || cr.PID != -1 || cr.UID != 1000 {
		t.Fatalf("pid 0: %+v, %v", cr, err)
	}
	// uid 0 is root, a real identity, and must not be confused with "none".
	if cr, err := fromUcred(&unix.Ucred{Pid: 1, Uid: 0, Gid: 0}); err != nil || cr.UID != 0 {
		t.Fatalf("root: %+v, %v", cr, err)
	}
	for name, u := range map[string]*unix.Ucred{
		"nil":     nil,
		"no peer": {Pid: 0, Uid: noUID, Gid: noUID},
	} {
		if cr, err := fromUcred(u); err == nil {
			t.Errorf("%s was accepted: %+v", name, cr)
		}
	}
}

func TestOfFDReportsTheErrno(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := ofFD(int(f.Fd())); !errors.Is(err, unix.ENOTSOCK) {
		t.Fatalf("got %v, want ENOTSOCK", err)
	}
}
