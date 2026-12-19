// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/atls/identitypolicy"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
	"github.com/golang-jwt/jwt/v5"
)

// The first view approves an honest fixture. The source changes only once
// the replay mark is present. Restoring trust must not undo that mark.
func TestProductionProfilesRefreshTrustAfterCommit(t *testing.T) {
	replacement, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"attested", softwareProfile} {
		for _, role := range []string{"manager", "agent"} {
			for _, tc := range []struct {
				change string
				want   error
			}{
				{"disabled", clients.ErrDisabledKeyID},
				{"revoked", clients.ErrRevokedJWTID},
				{"replaced", jwt.ErrTokenSignatureInvalid},
				{"unavailable", ErrTrustSourceUnavailable},
				{"overlap", nil},
				{"unchanged", nil},
			} {
				t.Run(profile+"/"+role+"/"+tc.change, func(t *testing.T) {
					ctx := context.Background()
					software := newSoftwareOnlyFixture(t)
					base := software.base
					manager, agent := &base.profile.GrantAuthority, &base.profile.BindingAuthority
					bindingID := "binding-0001"
					verify := func() (AcceptedIdentity, error) { return base.profile.Verify(ctx, base.request) }
					if profile == softwareProfile {
						manager, agent = &software.profile.GrantAuthority, &software.profile.BindingAuthority
						bindingID = "binding-software-0001"
						verify = func() (AcceptedIdentity, error) { return software.profile.Verify(ctx, software.request) }
					}
					authority, kid, tokenID := manager, testManagerKeyID, "grant-0001"
					if role == "agent" {
						authority, kid, tokenID = agent, testAgentKeyID, bindingID
					}

					source := authority.TrustSource
					var refreshed bool
					authority.TrustSource = trustSourceFunc(func(ctx context.Context) (TrustSnapshot, error) {
						snapshot, err := source.Snapshot(ctx)
						if err != nil || base.replay.count() == 0 {
							return snapshot, err
						}
						refreshed = true
						switch tc.change {
						case "disabled":
							snapshot.DisabledKeyIDs = []string{kid}
						case "revoked":
							snapshot.RevokedTokenIDs = []string{tokenID}
						case "replaced":
							snapshot.Keys = []clients.LocalKey{{KeyID: kid, Key: replacement}}
						case "unavailable":
							return TrustSnapshot{}, ErrTrustSourceUnavailable
						case "overlap":
							snapshot.Keys = append(snapshot.Keys, clients.LocalKey{KeyID: "rotation-next", Key: replacement})
						}
						return snapshot, nil
					})

					accepted, err := verify()
					if !errors.Is(err, tc.want) || !refreshed || base.replay.count() != 1 {
						t.Fatalf("Verify() error = %v, want %v, refreshed = %t, marks = %d", err, tc.want, refreshed, base.replay.count())
					}
					if (tc.want != nil && !reflect.DeepEqual(accepted, AcceptedIdentity{})) || (tc.want == nil && accepted.Agent == "") {
						t.Fatal("unexpected identity projection")
					}
					authority.TrustSource = source
					accepted, err = verify()
					if !errors.Is(err, identitypolicy.ErrReplayDetected) || !reflect.DeepEqual(accepted, AcceptedIdentity{}) {
						t.Fatalf("retry error = %v, want replay rejection with no identity", err)
					}
				})
			}
		}
	}
}

const softwareProfile = "software-only"

func TestProfileRefreshesAttestationKeyAfterCommit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	fixture := newProfileFixture(t)
	policy := fixture.profile.Attestation.(SignedAttestationPolicy)
	fixture.profile.Attestation = attestationPolicyFunc(func(ctx context.Context, result AttestationResult, binder string, at time.Time) error {
		current := policy
		if fixture.replay.count() != 0 {
			current.DisabledKeyIDs = []string{testAttesterKeyID}
		}
		return current.Verify(ctx, result, binder, at)
	})
	accepted, err := fixture.profile.Verify(ctx, fixture.request)
	if !errors.Is(err, ErrDisabledAttestationKey) || !reflect.DeepEqual(accepted, AcceptedIdentity{}) || fixture.replay.count() != 1 {
		t.Fatalf("expected disabled attester, empty identity and one mark, got error %v and %d marks", err, fixture.replay.count())
	}
	fixture.profile.Attestation = policy
	accepted, err = fixture.profile.Verify(ctx, fixture.request)
	if !errors.Is(err, identitypolicy.ErrReplayDetected) || !reflect.DeepEqual(accepted, AcceptedIdentity{}) {
		t.Fatalf("retry error = %v, want replay rejection with no identity", err)
	}
}

// Match Tamarin's notice_after_own_read and Quint's noticeAfterReadTest.
// The Agent snapshot delivers the Manager update between the final reads.
func TestManagerNoticeAfterOwnRead(t *testing.T) {
	for _, mode := range []string{"attested", softwareProfile} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			software := newSoftwareOnlyFixture(t)
			base := software.base
			manager, agent := &base.profile.GrantAuthority, &base.profile.BindingAuthority
			verify := func() (AcceptedIdentity, error) { return base.profile.Verify(ctx, base.request) }
			if mode == softwareProfile {
				manager, agent = &software.profile.GrantAuthority, &software.profile.BindingAuthority
				verify = func() (AcceptedIdentity, error) { return software.profile.Verify(ctx, software.request) }
			}
			originalManager, originalAgent := manager.TrustSource, agent.TrustSource
			var refreshed, disabled bool
			manager.TrustSource = trustSourceFunc(func(ctx context.Context) (TrustSnapshot, error) {
				snapshot, err := originalManager.Snapshot(ctx)
				if disabled {
					snapshot.DisabledKeyIDs = []string{testManagerKeyID}
				} else if base.replay.count() == 1 {
					refreshed = true
				}
				return snapshot, err
			})
			agent.TrustSource = trustSourceFunc(func(ctx context.Context) (TrustSnapshot, error) {
				if base.replay.count() == 1 {
					if !refreshed {
						t.Fatal("Agent refreshed before Manager")
					}
					disabled = true
				}
				return originalAgent.Snapshot(ctx)
			})
			got, err := verify()
			if err != nil || got.Agent == "" || !disabled || base.replay.count() != 1 {
				t.Fatalf("in-flight decision: err=%v, disabled=%t, marks=%d", err, disabled, base.replay.count())
			}
			// The next verification sees the disabled key before the replay check.
			got, err = verify()
			if !errors.Is(err, clients.ErrDisabledKeyID) || !reflect.DeepEqual(got, AcceptedIdentity{}) || base.replay.count() != 1 {
				t.Fatalf("subsequent verification: err=%v, marks=%d", err, base.replay.count())
			}
			manager.TrustSource = originalManager
			got, err = verify()
			if !errors.Is(err, identitypolicy.ErrReplayDetected) || !reflect.DeepEqual(got, AcceptedIdentity{}) {
				t.Fatalf("restored trust: expected replay rejection, got %v", err)
			}
		})
	}
}
