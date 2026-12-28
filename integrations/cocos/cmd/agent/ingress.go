// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"sync"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/ingress"
)

// CVMS keeps one manager for the VM, but each proxy and its TLS configuration
// belong to one computation. CVMS checks the run ID before calling Stop.
type computationIngress struct {
	mu       sync.Mutex
	newProxy func() ingress.ProxyServer
	active   ingress.ProxyServer
	stopErr  error
}

func (m *computationIngress) Start(cfg ingress.ProxyConfig, job ingress.ProxyContext) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.stopErr != nil {
		return m.stopErr
	}
	if m.active != nil {
		return errors.New("computation ingress already active")
	}
	proxy := m.newProxy()
	if err := proxy.Start(cfg, job); err != nil {
		// The pinned proxy returns startup errors before serving.
		return err
	}
	m.active = proxy
	return nil
}

func (m *computationIngress) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.active == nil || m.stopErr != nil {
		return m.stopErr
	}
	if err := m.active.Stop(); err != nil {
		// The single-use proxy marks itself stopped before Shutdown returns.
		// A second Stop could return nil without confirming that it drained.
		m.stopErr = err
		return err
	}
	m.active = nil
	return nil
}
