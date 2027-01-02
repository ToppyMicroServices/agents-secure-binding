// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package llmruntime

import (
	"net"

	"golang.org/x/sys/unix"
)

func sameServer(conn net.Conn, pid int) bool {
	socket, ok := conn.(*net.UnixConn)
	if !ok || pid <= 0 {
		return false
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return false
	}
	var matched bool
	err = raw.Control(func(fd uintptr) {
		peer, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		matched = err == nil && int(peer.Pid) == pid
	})
	return err == nil && matched
}
