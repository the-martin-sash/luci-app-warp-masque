package main

import (
	"net"

	"golang.org/x/sys/unix"
)

// setProbeMTU: packets leave unfragmented and the kernel keeps its own idea of
// the path's MTU out of it, as QUIC's search for the size needs.
func setProbeMTU(c *net.UDPConn) {
	if raw, err := c.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
		})
	}
}
