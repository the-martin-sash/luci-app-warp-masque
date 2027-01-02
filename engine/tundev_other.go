//go:build !linux

package main

import (
	"fmt"
	"io"
	"net"
	"runtime"
)

func openTUN(string, int) (io.ReadWriteCloser, error) {
	return nil, fmt.Errorf("the tunnel command needs Linux, not %s", runtime.GOOS)
}

func setLink(string, int) error { return nil }

func setProbeMTU(*net.UDPConn) {}
