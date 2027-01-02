// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"sync"
	"testing"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/ingress"
)

type proxyProbe struct {
	starts, stops     int
	cfg               ingress.ProxyConfig
	job               ingress.ProxyContext
	startErr, stopErr error
}

func (p *proxyProbe) Start(cfg ingress.ProxyConfig, job ingress.ProxyContext) error {
	p.starts++
	p.cfg, p.job = cfg, job
	return p.startErr
}

func (p *proxyProbe) Stop() error {
	p.stops++
	if p.stops > 1 {
		return nil // Like the pinned proxy, even after a shutdown failure.
	}
	return p.stopErr
}

func TestComputationIngress(t *testing.T) {
	a := ingress.ProxyContext{ID: "a", Name: "first"}
	b := ingress.ProxyContext{ID: "b", Name: "second"}
	cfgA := ingress.ProxyConfig{CertFile: "fixture-a", ClientCAFile: "ca-a", AttestedTLS: true}
	cfgB := ingress.ProxyConfig{CertFile: "fixture-b", ClientCAFile: "ca-b"}
	failure := errors.New("synthetic failure")
	for _, tc := range []struct {
		name              string
		startErr, stopErr error
	}{
		{"clean stop", nil, nil},
		{"start failure", failure, nil},
		{"uncertain stop", nil, failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := &proxyProbe{startErr: tc.startErr, stopErr: tc.stopErr}
			second := new(proxyProbe)
			created := 0
			m := computationIngress{newProxy: func() ingress.ProxyServer {
				created++
				if created == 1 {
					return first
				}
				return second
			}}
			if err := m.Stop(); err != nil {
				t.Fatal(err)
			}
			if err := m.Start(cfgA, a); !errors.Is(err, tc.startErr) || first.cfg != cfgA || first.job != a {
				t.Fatalf("first start lost its configuration or changed its result: %v", err)
			}
			if tc.startErr == nil {
				if m.Start(cfgB, b) == nil || created != 1 {
					t.Fatal("overlap allocated or replaced a live proxy")
				}
				for range 2 {
					if err := m.Stop(); !errors.Is(err, tc.stopErr) || first.stops != 1 {
						t.Fatalf("repeated stop lost the first outcome: %v", err)
					}
				}
			} else if m.Stop() != nil || first.stops != 0 {
				t.Fatal("retained a proxy that did not start")
			}
			if tc.stopErr != nil {
				if !errors.Is(m.Start(cfgB, b), failure) || created != 1 || second.starts != 0 {
					t.Fatal("replaced ingress without a confirmed stop")
				}
				return
			}
			if err := m.Start(cfgB, b); err != nil {
				t.Fatal(err)
			}
			if created != 2 || first.starts != 1 || second.starts != 1 || second.cfg != cfgB || second.job != b {
				t.Fatal("next computation did not receive a fresh configured proxy")
			}
			if m.Stop() != nil || second.stops != 1 {
				t.Fatal("failed to stop second proxy")
			}
		})
	}
}

func TestConcurrentIngress(t *testing.T) {
	var created []*proxyProbe
	m := computationIngress{newProxy: func() ingress.ProxyServer {
		p := new(proxyProbe)
		created = append(created, p)
		return p
	}}
	var group sync.WaitGroup
	accepted := make(chan string, 2)
	for _, id := range []string{"a", "b"} {
		group.Go(func() {
			if m.Start(ingress.ProxyConfig{CertFile: id}, ingress.ProxyContext{ID: id}) == nil {
				accepted <- id
			}
		})
	}
	group.Wait()
	if len(created) != 1 || len(accepted) != 1 {
		t.Fatal("expected a single owner")
	}
	if id := <-accepted; created[0].job.ID != id || created[0].cfg.CertFile != id {
		t.Fatal("configuration does not match active computation")
	}
	for range 2 {
		group.Go(func() {
			if err := m.Stop(); err != nil {
				t.Errorf("stop: %v", err)
			}
		})
	}
	group.Wait()
	if created[0].stops != 1 {
		t.Fatal("expected exactly one stop")
	}
}
