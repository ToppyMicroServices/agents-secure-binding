// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package llmruntime

import "net"

func sameServer(net.Conn, int) bool { return false }
