// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin || freebsd

package peercred

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFromXucredJudgesTheAnswer(t *testing.T) {
	good := &unix.Xucred{Version: xucredVersion, Uid: 501, Ngroups: 2}
	good.Groups[0], good.Groups[1] = 20, 12
	cr, err := fromXucred(good)
	if err != nil || cr.UID != 501 || cr.GID != 20 || cr.PID != -1 {
		t.Fatalf("good answer: %+v, %v", cr, err)
	}
	for name, x := range map[string]*unix.Xucred{
		"nil":            nil,
		"other version":  {Version: xucredVersion + 1, Uid: 501, Ngroups: 1},
		"no group":       {Version: xucredVersion, Uid: 501, Ngroups: 0},
		"too many group": {Version: xucredVersion, Uid: 501, Ngroups: 255},
	} {
		if cr, err := fromXucred(x); err == nil {
			t.Errorf("%s was accepted: %+v", name, cr)
		}
	}
}

// The error of the system call itself reaches the caller, with its errno.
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
