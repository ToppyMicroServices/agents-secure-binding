// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// Package composite implements the opt-in Direct-Agent v1 inference gate
// from SSOT 11.3 for one measured CUDA worker and one authenticated GPU.
package composite

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const ProfileID = "asb.composite-attestation.v1"

// ErrDenied deliberately excludes identifiers, evidence and worker output.
var ErrDenied = errors.New("composite: inference denied")

// ErrCleanup follows an attempted execution. Output may already have
// been delivered. Keep the device isolated and do not retry the invocation.
var ErrCleanup = errors.New("composite: cleanup unconfirmed")

var (
	deviceID = regexp.MustCompile(`^GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestID = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Policy is local. GPUKey identifies the attested device's authenticated
// channel key. GPUAuthority is the key of the independent GPU appraiser.
type Policy struct {
	// AllowPublicPreload must be true only for non-confidential weights
	// and adapters that may be placed on the GPU before appraisal.
	AllowPublicPreload                            bool
	Revision, TEE, CPUMeasurement, GPUMeasurement string
	EndpointKey, GPUKey, Device, Runtime          string
	CPUAuthority, GPUAuthority                    ed25519.PublicKey
	MaxAge                                        time.Duration
}

func (p Policy) valid() bool {
	return p.AllowPublicPreload && (p.TEE == "TDX" || p.TEE == "SEV-SNP") && name(p.Revision) &&
		digestID.MatchString(p.EndpointKey) && digestID.MatchString(p.GPUKey) &&
		digestID.MatchString(p.Runtime) && deviceID.MatchString(p.Device) &&
		name(p.CPUMeasurement) && name(p.GPUMeasurement) &&
		len(p.CPUAuthority) == ed25519.PublicKeySize && len(p.GPUAuthority) == ed25519.PublicKeySize &&
		!p.CPUAuthority.Equal(p.GPUAuthority) && p.MaxAge > 0
}

func name(s string) bool {
	return len(s) > 0 && len(s) <= 1024 && utf8.ValidString(s) && strings.TrimSpace(s) == s &&
		!strings.ContainsAny(s, "\x00\r\n")
}

func digest(raw []byte) string {
	h := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(h[:])
}

// Execution identifies a single private worker. Context is a live CUDA
// context ID. Generation is fresh even when a device or context ID recurs.
type Execution struct {
	WorkerPID                                           int
	Device, Context, Generation, Model, Runtime, Python string
	Server                                              string `json:",omitempty"`
}

// Challenge contains only references. Never send prompts, TLS secrets
// or the v1 tokens to an appraisal service. Use separate role nonces.
type Challenge struct {
	Attempt string
	Work    Execution
}

func (c Challenge) nonce(role string) [32]byte {
	b, err := json.Marshal(c)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(append([]byte(ProfileID+"\x00"+role+"\x00"), b...))
}

func (c Challenge) CPUNonce() [32]byte { return c.nonce("cpu") }
func (c Challenge) GPUNonce() [32]byte { return c.nonce("nvidia-gpu") }

// Path is measured by the trusted guest and driver. Link identifies a
// particular protected association, including its non-reusable generation.
// The peer key is independently identified by the GPU appraisal.
type Path struct {
	Work                              Execution
	EndpointKey, PeerKey, Link        string
	Protected, Exclusive, DeviceFence bool
}

// Validity uses Unix seconds. The authority must cap Expires by the
// earliest applicable collateral, authorization and allocation deadline.
type Validity struct {
	Issued, Expires int64
}

func (v Validity) valid(now time.Time, maxAge time.Duration) bool {
	return v.Issued > 0 && v.Issued <= now.Unix() && now.Unix() < v.Expires &&
		now.Before(time.Unix(v.Issued, 0).Add(maxAge))
}

// CPU is a normalized signed appraisal of the serving TEE and measured
// controller's endpoint-to-path association, separate from the v1 caller.
type CPU struct {
	Nonce            [32]byte
	TEE, Measurement string
	Production       bool
	Path             Path
	Validity
}

// GPU is a normalized signed appraisal of a single NVIDIA device.
// Production requires secure boot, no debug/devtools and approved TCB.
type GPU struct {
	Nonce                          [32]byte
	Device, Key, Mode, Measurement string
	Production                     bool
	Validity
}

func statement(role string, result any) []byte {
	raw, err := json.Marshal(result)
	if err != nil {
		return nil
	}
	return append([]byte(ProfileID+"\x00appraisal\x00"+role+"\x00"), raw...)
}

// SigningBytes fixes the authenticated bytes for external appraisers.
func (c CPU) SigningBytes() []byte { return statement("cpu", c) }
func (g GPU) SigningBytes() []byte { return statement("nvidia-gpu", g) }

// Evidence carries independent trusted appraisals, never self-asserted flags.
type Evidence struct {
	CPU                        CPU
	GPU                        GPU
	CPUSignature, GPUSignature []byte
}

func (e Evidence) verify(p Policy, q Challenge, now time.Time) bool {
	c, g := e.CPU, e.GPU
	return c.Nonce == q.CPUNonce() && g.Nonce == q.GPUNonce() &&
		c.Production && c.TEE == p.TEE && c.Measurement == p.CPUMeasurement &&
		g.Production && g.Mode == "CC-On" && g.Measurement == p.GPUMeasurement &&
		g.Device == p.Device && g.Key == p.GPUKey && g.Device == q.Work.Device &&
		c.Path.Work == q.Work && c.Path.EndpointKey == p.EndpointKey &&
		c.Path.Protected && c.Path.Exclusive && c.Path.DeviceFence && name(c.Path.Link) && c.Path.PeerKey == g.Key &&
		c.valid(now, p.MaxAge) && g.valid(now, p.MaxAge) &&
		ed25519.Verify(p.CPUAuthority, c.SigningBytes(), e.CPUSignature) &&
		ed25519.Verify(p.GPUAuthority, g.SigningBytes(), e.GPUSignature)
}
