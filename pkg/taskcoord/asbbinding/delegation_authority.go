// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package asbbinding

import (
	"context"
	"slices"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/policydecision"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/taskcoord"
)

// DelegationAuthority describes an explicit, nonempty set of literal rights
// in a verifier-controlled, versioned policy namespace. Each identifier must
// denote a complete permission in that namespace, including its resource.
// The deployment must change PolicyVersion if the meaning of a right changes.
// This flat set model does not interpret wildcards, implications or conditions.
type DelegationAuthority struct {
	PolicyVersion string
	Rights        []string
}

// Digest derives the lowercase authority_digest value via Digest.String().
// The transcript uses the Human profile's length-framed fields after a
// separate domain and NUL. Sorting is bytewise and identifiers are exact.
func (a DelegationAuthority) Digest() (Digest, error) {
	if err := validateID("policy_version", a.PolicyVersion); err != nil {
		return Digest{}, err
	}
	if len(a.Rights) == 0 {
		return Digest{}, invalid("missing authority rights")
	}
	var encoder transcriptEncoder
	encoder.buffer.WriteString("ASB-TASKCOORD-DELEGATION-AUTHORITY-v1\x00")
	encoder.addString("policy_version", a.PolicyVersion)
	rights := slices.Clone(a.Rights)
	slices.Sort(rights)
	for i, right := range rights {
		if err := validateID("right", right); err != nil {
			return Digest{}, err
		}
		if i > 0 && right == rights[i-1] {
			return Digest{}, invalid("duplicate authority right")
		}
		encoder.addString("right", right)
	}
	return encoder.digest()
}

// NewDraft10DelegationVerifier wraps a deployment's decision verifier with
// an additional containment check for draft-10 §11. Install the result in
// IngressPolicy.DelegationVerifier or pass it to Profile.Delegate. Provision
// both assignments with digests from DelegationAuthority.Digest. The registry
// is a snapshot of trusted local input, never a projection from the caller.
//
// The wrapped verifier still owns current authorization, inherited conditions,
// recipient eligibility and other policy limits. A digest missing from the
// registry fails closed. Legacy verifiers keep their original digest rules.
func NewDraft10DelegationVerifier(decisions DelegationDecisionVerifier, authorities ...DelegationAuthority) (DelegationDecisionVerifier, error) {
	if isNilDelegationVerifier(decisions) {
		return nil, ErrMissingDelegationVerifier
	}
	if len(authorities) == 0 {
		return nil, invalid("missing delegation authorities")
	}
	type scope struct {
		version string
		rights  map[string]struct{}
	}
	registry := make(map[string]scope, len(authorities))
	for _, authority := range authorities {
		digest, err := authority.Digest()
		if err != nil {
			return nil, err
		}
		rights := make(map[string]struct{}, len(authority.Rights))
		for _, right := range authority.Rights {
			rights[right] = struct{}{}
		}
		registry[digest.String()] = scope{version: authority.PolicyVersion, rights: rights}
	}
	return DelegationDecisionVerifierFunc(func(ctx context.Context, parent taskcoord.Assignment, request DelegationRequest, at time.Time) (DelegationDecision, error) {
		result, err := decisions.VerifyDelegation(ctx, parent, request, at)
		if err != nil {
			return DelegationDecision{}, err
		}
		if result.Outcome != policydecision.Permit {
			return result, nil
		}
		v := result.Verified
		if !delegationMatches(v, parent, request, at) || request.ParentAssignmentID != parent.AssignmentID ||
			request.ExpectedRevision != parent.Revision || request.ParentTaskID != parent.TaskID ||
			request.ParticipantID != parent.ParticipantID {
			return DelegationDecision{Outcome: policydecision.Indeterminate}, nil
		}
		source, ok := registry[v.ParentAuthorityDigest]
		child, found := registry[v.ChildAuthorityDigest]
		if !ok || !found || source.version != child.version {
			return DelegationDecision{Outcome: policydecision.Indeterminate}, nil
		}
		for right := range child.rights {
			if _, ok := source.rights[right]; !ok {
				return DelegationDecision{Outcome: policydecision.Deny}, nil
			}
		}
		return result, nil
	}), nil
}

func delegationMatches(v taskcoord.VerifiedDelegation, parent taskcoord.Assignment, request DelegationRequest, at time.Time) bool {
	return v.Validate() == nil && !v.VerifiedAt.After(at) && v.DecisionID == request.DecisionID &&
		v.ParentAssignmentID == parent.AssignmentID && v.ChildAssignmentID == request.ChildAssignmentID &&
		v.FromParticipantID == parent.ParticipantID && v.ToParticipantID == request.TargetParticipantID &&
		v.ParentAuthorityDigest == parent.AuthorityDigest && v.ChildAuthorityDigest == request.AuthorityDigest
}
