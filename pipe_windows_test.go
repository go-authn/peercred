// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package peercred

import (
	"errors"
	"fmt"
	"net"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// pipePair makes a real named pipe in this process: the server instance handle
// and a client connected to it.
func pipePair(t *testing.T) windows.Handle {
	t.Helper()
	name, err := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\pipe\peercred-test-%d`, os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_WAIT, 1, 4096, 4096, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(srv) })
	done := make(chan error, 1)
	go func() {
		err := windows.ConnectNamedPipe(srv, nil)
		if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			err = nil
		}
		done <- err
	}()
	cl, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(cl) })
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return srv
}

func ownSID(t *testing.T) string {
	t.Helper()
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

func TestClientPIDAndSID(t *testing.T) {
	srv := pipePair(t)
	pid, err := ClientPID(uintptr(srv))
	if err != nil || pid != uint32(os.Getpid()) {
		t.Fatalf("ClientPID = %d, %v; want %d", pid, err, os.Getpid())
	}
	sid, err := ClientSID(uintptr(srv))
	if err != nil || sid != ownSID(t) {
		t.Fatalf("ClientSID = %q, %v; want %q", sid, err, ownSID(t))
	}
}

func TestBadHandleRefuses(t *testing.T) {
	if _, err := ClientPID(0); err == nil {
		t.Error("ClientPID(0) named a process")
	}
	if _, err := ClientSID(0); err == nil {
		t.Error("ClientSID(0) named an account")
	}
}

func TestPipeClientSIDNeedsAPipe(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, err := PipeClientSID(a); !errors.Is(err, ErrNotPipe) {
		t.Fatalf("got %v, want ErrNotPipe", err)
	}
}
