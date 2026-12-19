// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package production

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ErrDraft10Evidence indicates unavailable or incompatible required evidence.
var ErrDraft10Evidence = errors.New("production: draft-10 evidence requirements not satisfied")

// Draft10Scope identifies the operation and channel verified by the profile.
// BindingContextSHA256 must cover the exact operation under local policy.
type Draft10Scope struct {
	Actor, GrantHash, BindingContextSHA256, TLSExporterSHA256 string
}

// Draft10ModelUse distinguishes authorization before a run from reliance
// on a particular prediction made by an earlier run.
type Draft10ModelUse string

const (
	Draft10Invocation Draft10ModelUse = "invocation"
	Draft10Prediction Draft10ModelUse = "prediction"
)

// Draft10Requirements is trusted local policy. The zero value requests no
// additional evidence. Identifiers compare exactly. Each inherited condition
// is a versioned policy identifier for the verified parent authority.
type Draft10Requirements struct {
	HumanApprover            string
	ParentGrantHash          string
	ParentTaskRef            string // optional additional constraint on a derived grant
	InheritedConditions      []string
	ExternalProducer         string
	Prerequisites            []string
	ModelUse                 Draft10ModelUse
	StartingState            string
	UpdateRule               string
	PredictionID             string // required only for Draft10Prediction
	RequireCurrentGeneration bool
}

// Draft10Evidence is a trusted in-process projection for one exact Scope.
// ExpiresAt is the earliest deadline of the supporting evidence. No field
// may be populated solely from unverified request or token claims.
type Draft10Evidence struct {
	Scope     Draft10Scope
	ExpiresAt time.Time

	// ApprovedBy requires independently verified approval of this operation.
	ApprovedBy string

	// DerivedGrantVerified covers the parent, authority limits, downstream
	// actor, confirmation key and audience of the exact grant in Scope.
	ParentGrantHash      string
	ParentTaskRef        string
	DerivedGrantVerified bool
	InheritedConditions  []string
	// Each entry names a separately authorized replacement actually applied
	// to this child, keyed by the original condition identifier.
	AuthorizedReplacements map[string]string

	ExternalProducer string
	ExternalVerified bool
	Prerequisites    map[string]bool // all dependencies, true only for verified success

	// RuntimeEnforced covers the invocation's starting state and enforcement
	// of the rule throughout the run. For a later prediction, UpdatesVerified
	// covers the actual updates of RunID. PredictionRunID identifies the run
	// linked to PredictionID by the authenticated prediction record.
	StartingState   string
	UpdateRule      string
	RuntimeEnforced bool
	PredictionID    string
	RunID           string
	PredictionRunID string
	UpdatesVerified bool

	// CurrentGeneration comes from the current policy authority on each
	// call. Its trusted counter must survive model and verifier rollback.
	ChallengeGeneration uint64
	AppraisalGeneration uint64
	CurrentGeneration   uint64
}

// Draft10EvidenceVerifier authenticates all sources and their binding to the
// supplied scope. It checks freshness, policy and profile compatibility and
// returns only independently established facts. Model facts must come from
// an appraisal for this operation. Calls can repeat around a replay commit.
type Draft10EvidenceVerifier func(context.Context, Draft10Scope) (Draft10Evidence, error)

func (r Draft10Requirements) requiresAttestation() bool {
	return r.ModelUse != "" || r.StartingState != "" || r.UpdateRule != "" ||
		r.PredictionID != "" || r.RequireCurrentGeneration
}

func (r Draft10Requirements) check(ctx context.Context, scope Draft10Scope, verify Draft10EvidenceVerifier, now time.Time) (time.Time, error) {
	derived := r.ParentGrantHash != "" || r.ParentTaskRef != "" || len(r.InheritedConditions) != 0
	external := r.ExternalProducer != "" || len(r.Prerequisites) != 0
	if !derived && !external && r.HumanApprover == "" && !r.requiresAttestation() {
		return time.Time{}, nil
	}
	if ctx == nil {
		return time.Time{}, ErrMissingContext
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	if now.IsZero() {
		return time.Time{}, ErrInvalidCurrentTime
	}
	if verify == nil || !evidenceID(scope.Actor) || !evidenceID(scope.GrantHash) ||
		!evidenceID(scope.BindingContextSHA256) || !evidenceID(scope.TLSExporterSHA256) {
		return time.Time{}, ErrDraft10Evidence
	}
	e, err := verify(ctx, scope)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %w", ErrDraft10Evidence, err)
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	expiry := e.ExpiresAt.Round(0)
	if e.Scope != scope || expiry.IsZero() || !expiry.After(now.Round(0)) {
		return time.Time{}, ErrDraft10Evidence
	}
	if r.HumanApprover != "" && (!evidenceID(r.HumanApprover) || e.ApprovedBy != r.HumanApprover) {
		return time.Time{}, ErrDraft10Evidence
	}
	if derived && !r.matchesDerivedGrant(e) {
		return time.Time{}, ErrDraft10Evidence
	}
	if external && !r.matchesExternal(e) {
		return time.Time{}, ErrDraft10Evidence
	}
	if r.requiresAttestation() && !r.matchesModel(e) {
		return time.Time{}, ErrDraft10Evidence
	}
	return expiry, nil
}

func (r Draft10Requirements) matchesDerivedGrant(e Draft10Evidence) bool {
	if !e.DerivedGrantVerified || !evidenceID(r.ParentGrantHash) || e.ParentGrantHash != r.ParentGrantHash ||
		(r.ParentTaskRef != "" && (!evidenceID(r.ParentTaskRef) || e.ParentTaskRef != r.ParentTaskRef)) {
		return false
	}
	for _, id := range r.InheritedConditions {
		if !evidenceID(id) {
			return false
		}
		if slices.Contains(e.InheritedConditions, id) {
			continue
		}
		if replacement := e.AuthorizedReplacements[id]; !evidenceID(replacement) || replacement == id {
			return false
		}
	}
	return true
}

func (r Draft10Requirements) matchesExternal(e Draft10Evidence) bool {
	if !e.ExternalVerified || !evidenceID(r.ExternalProducer) || e.ExternalProducer != r.ExternalProducer {
		return false
	}
	// Cover both the local minimum and dependencies of this particular result.
	for _, id := range r.Prerequisites {
		if !e.Prerequisites[id] {
			return false
		}
	}
	for id, verified := range e.Prerequisites {
		if !evidenceID(id) || !verified {
			return false
		}
	}
	return true
}

func (r Draft10Requirements) matchesModel(e Draft10Evidence) bool {
	if r.RequireCurrentGeneration && (e.CurrentGeneration == 0 || e.ChallengeGeneration != e.CurrentGeneration ||
		e.AppraisalGeneration != e.CurrentGeneration) {
		return false
	}
	if !evidenceID(r.StartingState) || !evidenceID(r.UpdateRule) ||
		e.StartingState != r.StartingState || e.UpdateRule != r.UpdateRule {
		return false
	}
	switch r.ModelUse {
	case Draft10Invocation:
		return r.PredictionID == "" && e.RuntimeEnforced
	case Draft10Prediction:
		return evidenceID(r.PredictionID) && e.PredictionID == r.PredictionID &&
			evidenceID(e.RunID) && e.RunID == e.PredictionRunID && e.UpdatesVerified
	default:
		return false
	}
}

func evidenceID(id string) bool {
	return id != "" && strings.TrimSpace(id) == id
}
