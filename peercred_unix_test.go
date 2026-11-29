// SPDX-License-Identifier: BSD-3-Clause

//go:build linux || darwin || freebsd

package peercred

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// socketDir is short on purpose: a unix socket's path is limited to about a
// hundred bytes, and a Mac's per-user temporary directory uses half of it.
func socketDir(t *testing.T) string {
	t.Helper()
	base := ""
	if st, err := os.Stat("/tmp"); err == nil && st.IsDir() {
		base = "/tmp"
	}
	d, err := os.MkdirTemp(base, "pc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// pair is one unix connection seen from both ends.
func pair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(socketDir(t), "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		got <- c
	}()
	client, err = net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-got
	if server == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

func TestOfNamesTheOtherEndFromBothSides(t *testing.T) {
	c, s := pair(t)
	for name, conn := range map[string]net.Conn{"server sees client": s, "client sees server": c} {
		cr, err := Of(conn)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cr.UID != uint32(os.Geteuid()) {
			t.Errorf("%s: uid %d, want %d", name, cr.UID, os.Geteuid())
		}
		if runtime.GOOS == "linux" && cr.GID != uint32(os.Getegid()) {
			t.Errorf("%s: gid %d, want %d", name, cr.GID, os.Getegid())
		}
		if runtime.GOOS != "freebsd" && cr.PID != int32(os.Getpid()) {
			t.Errorf("%s: pid %d, want %d", name, cr.PID, os.Getpid())
		}
	}
	if u, err := UID(s); err != nil || u != uint32(os.Geteuid()) {
		t.Errorf("UID = %d, %v", u, err)
	}
}

func TestRequire(t *testing.T) {
	_, s := pair(t)
	if err := Require(s, uint32(os.Geteuid())); err != nil {
		t.Fatalf("own uid refused: %v", err)
	}
	err := Require(s, uint32(os.Geteuid())+1)
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("another uid: %v, want ErrDenied", err)
	}
}

// A failed lookup must refuse: the closed socket cannot be asked.
func TestFailedLookupRefuses(t *testing.T) {
	_, s := pair(t)
	s.Close()
	if _, err := Of(s); err == nil {
		t.Fatal("closed connection was named")
	}
	err := Require(s, uint32(os.Geteuid()))
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("Require on a closed connection: %v, want ErrDenied", err)
	}
}

func TestNotUnixRefuses(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
		}
	}()
	tc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	var nilUnix *net.UnixConn
	for name, c := range map[string]net.Conn{"tcp": tc, "net.Pipe": a, "nil": nil, "nil *UnixConn": nilUnix} {
		if _, err := Of(c); !errors.Is(err, ErrNotUnix) {
			t.Errorf("%s: %v, want ErrNotUnix", name, err)
		}
		if err := Require(c, 0); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: Require %v, want ErrDenied", name, err)
		}
	}
}

// A *net.UnixConn that was never opened has no descriptor to ask.
func TestZeroUnixConnRefuses(t *testing.T) {
	_, err := Of(&net.UnixConn{})
	if err == nil || errors.Is(err, ErrNotUnix) {
		t.Fatalf("got %v, want the SyscallConn error", err)
	}
	if !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("got %v, want EINVAL", err)
	}
}

// A unix socket with no peer (an unconnected datagram socket) is a socket the
// kernel cannot name a peer of: the kernel's refusal reaches the caller.
func TestUnconnectedSocketRefuses(t *testing.T) {
	pc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(socketDir(t), "d"), Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if cr, err := Of(pc); err == nil {
		t.Fatalf("an unconnected socket was named: %+v", cr)
	}
	if err := Require(pc, uint32(os.Geteuid())); !errors.Is(err, ErrDenied) {
		t.Fatalf("Require: %v, want ErrDenied", err)
	}
}

func TestOfFDRefusesANonSocket(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := ofFD(int(f.Fd())); err == nil {
		t.Fatal("/dev/null was named as a peer")
	}
}
