// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients"
)

// Both verifiers use one replay store. Delivery of a Manager update is
// independent of reachability of that store. The first verifier rejects
// before reservation, so the second still has an unused request to check.
func TestVerifierRevocationVisibility(t *testing.T) {
	for _, tc := range []struct {
		name        string
		unavailable bool
		observed    bool
		want        error
	}{
		{"pending notice", false, false, nil},
		{"source offline", true, false, ErrTrustSourceUnavailable},
		{"notice delivered", false, true, clients.ErrDisabledKeyID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newProfileFixture(t)
			left, right := f.profile, f.profile
			ctx := context.Background()
			source := left.GrantAuthority.TrustSource
			disabled := trustSourceFunc(func(ctx context.Context) (TrustSnapshot, error) {
				snapshot, err := source.Snapshot(ctx)
				snapshot.DisabledKeyIDs = []string{testManagerKeyID}
				return snapshot, err
			})
			left.GrantAuthority.TrustSource = disabled
			verifyDenied := func(p Profile, want error, marks int) {
				t.Helper()
				got, err := p.Verify(ctx, f.request)
				if !errors.Is(err, want) || !reflect.DeepEqual(got, AcceptedIdentity{}) || f.replay.count() != marks {
					t.Fatalf("expected denial %v and %d marks, got %v and %d marks", want, marks, err, f.replay.count())
				}
			}
			verifyDenied(left, clients.ErrDisabledKeyID, 0)
			var reads []int
			right.GrantAuthority.TrustSource = trustSourceFunc(func(ctx context.Context) (TrustSnapshot, error) {
				reads = append(reads, f.replay.count())
				switch {
				case tc.unavailable:
					return TrustSnapshot{}, ErrTrustSourceUnavailable
				case tc.observed:
					return disabled.Snapshot(ctx)
				default:
					return source.Snapshot(ctx)
				}
			})
			marks := 0
			if tc.want != nil {
				verifyDenied(right, tc.want, 0)
			} else {
				got, err := right.Verify(ctx, f.request)
				if err != nil || got.Agent != "change-agent-01" || !reflect.DeepEqual(reads, []int{0, 1}) || f.replay.count() != 1 {
					t.Fatalf("lagging snapshot: err=%v marks at reads=%v marks=%d", err, reads, f.replay.count())
				}
				marks = 1
			}
			// Propagation closes new admissions without undoing any earlier mark.
			right.GrantAuthority.TrustSource = disabled
			verifyDenied(right, clients.ErrDisabledKeyID, marks)
		})
	}
}
