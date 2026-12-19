// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
)

func TestDraft10RegistryOrdersReplacementWithDecision(t *testing.T) {
	now := time.Unix(1800000000, 0)
	status := Draft10Status{GrantObservedAt: now, ProofObservedAt: now}
	registry := NewDraft10Registry(status)
	next := status
	next.GrantObservedAt = now.Add(time.Second)
	next.Grant.DisabledKeyIDs = []string{testManagerKeyID}
	entered := make(chan struct{})
	locked := make(chan bool, 1)
	published := make(chan error, 1)
	go func() {
		<-entered
		// Observe contention synchronously, without inferring it from a timeout.
		acquired := registry.mu.TryLock()
		if acquired {
			registry.mu.Unlock()
		}
		locked <- !acquired
		published <- registry.Replace(next)
	}()
	if err := registry.Decide(t.Context(), func(view Draft10Status) error {
		close(entered)
		if !<-locked || len(view.Grant.DisabledKeyIDs) != 0 {
			t.Error("update was not excluded during decision")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-published; err != nil {
		t.Fatal(err)
	}
	next.Grant.DisabledKeyIDs[0] = "changed"
	err := registry.Decide(t.Context(), func(view Draft10Status) error {
		if len(view.Grant.DisabledKeyIDs) != 1 || view.Grant.DisabledKeyIDs[0] != testManagerKeyID || !view.GrantObservedAt.Equal(next.GrantObservedAt) {
			t.Fatal("decision did not see the published update")
		}
		return clients.ErrDisabledKeyID
	})
	if !errors.Is(err, clients.ErrDisabledKeyID) {
		t.Fatalf("decision error = %v", err)
	}
}

func TestDraft10RegistryRejectsRoleRollback(t *testing.T) {
	now := time.Unix(1800000000, 0)
	initial := Draft10Status{GrantObservedAt: now, ProofObservedAt: now, PeerObservedAt: now}
	r := NewDraft10Registry(initial)
	later, earlier := now.Add(time.Second), now.Add(-time.Second)
	for _, next := range []Draft10Status{
		{GrantObservedAt: earlier, ProofObservedAt: later, PeerObservedAt: later},
		{GrantObservedAt: later, ProofObservedAt: earlier, PeerObservedAt: later},
		{GrantObservedAt: later, ProofObservedAt: later, PeerObservedAt: earlier},
	} {
		if !errors.Is(r.Replace(next), ErrInvalidAuthority) {
			t.Fatal("accepted a regressing observation")
		}
		got, err := r.Snapshot(t.Context())
		if err != nil || !got.GrantObservedAt.Equal(now) || !got.ProofObservedAt.Equal(now) {
			t.Fatal("failed update changed a role")
		}
	}
}

func TestDraft10RegistryCopiesStatus(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := signer.PublicKey
	pub.X = new(big.Int).Set(pub.X)

	status := Draft10Status{
		Grant: TrustSnapshot{Keys: []clients.LocalKey{{KeyID: testManagerKeyID, Key: make(ed25519.PublicKey, ed25519.PublicKeySize)}}},
		Proof: TrustSnapshot{
			Keys:            []clients.LocalKey{{KeyID: "proof-es256", Key: &pub}},
			RevokedTokenIDs: []string{"revoked"},
		},
	}
	r := NewDraft10Registry(status)
	mutate := func(view Draft10Status) {
		view.Grant.Keys[0].Key.(ed25519.PublicKey)[0] = 1
		view.Grant.Keys[0].Disabled = true
		view.Proof.RevokedTokenIDs[0] = "changed"
		view.Proof.Keys[0].Key.(*ecdsa.PublicKey).X.SetInt64(0)
	}
	mutate(status)
	for range 2 {
		got, err := r.Snapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got.Grant.Keys[0].Key.(ed25519.PublicKey)[0] != 0 || got.Grant.Keys[0].Disabled || got.Proof.RevokedTokenIDs[0] != "revoked" ||
			!got.Proof.Keys[0].Key.(*ecdsa.PublicKey).Equal(&signer.PublicKey) {
			t.Fatal("registry shared caller-owned status")
		}
		mutate(got)
	}
}

func TestDraft10RegistryUnavailable(t *testing.T) {
	unsupported := Draft10Status{Proof: TrustSnapshot{Keys: []clients.LocalKey{{Key: struct{}{}}}}}
	r := NewDraft10Registry(unsupported)
	if _, err := r.Snapshot(t.Context()); !errors.Is(err, ErrTrustSourceUnavailable) {
		t.Fatal(err)
	}
	if err := r.Replace(Draft10Status{}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := r.Decide(ctx, func(Draft10Status) error {
		t.Fatal("called decision after cancellation")
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled decision error = %v", err)
	}
}
