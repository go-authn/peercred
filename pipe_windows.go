// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package peercred

import (
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

// ErrNotPipe is returned for a connection that has no pipe handle.
var ErrNotPipe = errors.New("peercred: not a named pipe connection")

// handleConn is what a connection from a named-pipe listener offers.
type handleConn interface {
	net.Conn
	Fd() uintptr
}

// ClientPID is the process id of the client of the named pipe instance pipe,
// from GetNamedPipeClientProcessId. The handle must come from CreateNamedPipe.
// Process 0 is refused: it names nobody.
func ClientPID(pipe uintptr) (uint32, error) {
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(pipe), &pid); err != nil {
		return 0, fmt.Errorf("peercred: GetNamedPipeClientProcessId: %w", err)
	}
	if pid == 0 {
		return 0, errors.New("peercred: GetNamedPipeClientProcessId named no process")
	}
	return pid, nil
}

// ClientSID is the string SID (S-1-5-...) of the account whose token the
// client process of the named pipe instance pipe runs under. A process that
// cannot be opened or read is an error, never an empty SID.
func ClientSID(pipe uintptr) (string, error) {
	pid, err := ClientPID(pipe)
	if err != nil {
		return "", err
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", fmt.Errorf("peercred: OpenProcess: %w", err)
	}
	defer windows.CloseHandle(p)
	var tok windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &tok); err != nil {
		return "", fmt.Errorf("peercred: OpenProcessToken: %w", err)
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("peercred: GetTokenUser: %w", err)
	}
	s := u.User.Sid.String()
	if s == "" {
		return "", errors.New("peercred: the token names no SID")
	}
	return s, nil
}

// PipeClientSID is ClientSID for a connection accepted from a named-pipe
// listener (one that has Fd, as go-winio's does).
func PipeClientSID(c net.Conn) (string, error) {
	h, ok := c.(handleConn)
	if !ok {
		return "", fmt.Errorf("%w (%T)", ErrNotPipe, c)
	}
	return ClientSID(h.Fd())
}
