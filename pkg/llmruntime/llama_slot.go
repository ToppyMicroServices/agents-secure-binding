// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package llmruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"
)

// ErrKVUnconfirmed means that the private slot cannot be safely reassigned.
// Neither process exit nor a successful HTTP status confirms erasure.
var ErrKVUnconfirmed = errors.New("llm runtime: slot erasure unconfirmed")

var errSlotReceipt = errors.New("llm runtime: ambiguous slot response")

const (
	slotCheckTimeout = 5 * time.Second
	maxSlotResponse  = 64 * 1024
	slotsURL         = "http://asb-managed.invalid/slots"
)

// Probe the pinned server before admitting any input. Never address a
// slot on an external endpoint or accept a caller-supplied slot number.
func (g *managedServer) checkSlot(ctx context.Context) error {
	probe, cancel := context.WithTimeout(ctx, slotCheckTimeout)
	defer cancel()
	if g.eraseSlot(probe, false) != nil {
		return ErrKVUnconfirmed
	}
	return nil
}

func (g *managedServer) eraseSlot(ctx context.Context, used bool) error {
	before, err := g.slotTokens(ctx, used)
	if err != nil {
		return err
	}
	erased, err := g.requestErase(ctx)
	if err != nil || erased != before {
		return errSlotReceipt
	}
	after, err := g.slotTokens(ctx, used || before > 0)
	if err != nil || after != 0 || (g.protected && used && before == 0) {
		return ErrKVUnconfirmed
	}
	return nil
}

func (g *managedServer) requestErase(ctx context.Context) (int32, error) {
	var receipt map[string]json.RawMessage
	if err := g.slotJSON(ctx, http.MethodPost, slotsURL+"/0?action=erase", &receipt); err != nil {
		return 0, errSlotReceipt
	}
	erased, ok := slotCount(receipt["n_erased"])
	if !ok || len(receipt) != 2 || string(receipt["id_slot"]) != "0" {
		return 0, errSlotReceipt
	}
	return erased, nil
}

func slotCount(raw json.RawMessage) (int32, bool) {
	var n int32
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' || json.Unmarshal(raw, &n) != nil {
		return 0, false
	}
	return n, true
}

func (g *managedServer) slotTokens(ctx context.Context, used bool) (int32, error) {
	var slots []map[string]json.RawMessage
	if err := g.slotJSON(ctx, http.MethodGet, slotsURL, &slots); err != nil {
		return 0, err
	}
	if len(slots) != 1 || string(slots[0]["id"]) != "0" || string(slots[0]["is_processing"]) != "false" {
		return 0, ErrKVUnconfirmed
	}
	// llama.cpp omits both fields until a slot has served its first task.
	raw, present := slots[0]["n_prompt_tokens"]
	if !used && !present && slots[0]["id_task"] == nil {
		return 0, nil
	}
	n, ok := slotCount(raw)
	if !ok {
		return 0, ErrKVUnconfirmed
	}
	return n, nil
}

func (g *managedServer) slotJSON(ctx context.Context, method, endpoint string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, http.NoBody)
	if err != nil {
		return ErrKVUnconfirmed
	}
	req.Header.Set("Accept", jsonMediaType)
	resp, err := g.generator.client.Do(req)
	if err != nil {
		return ErrKVUnconfirmed
	}
	defer resp.Body.Close()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != jsonMediaType || resp.StatusCode != http.StatusOK {
		return ErrKVUnconfirmed
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSlotResponse+1))
	if err != nil || len(body) > maxSlotResponse || !utf8.Valid(body) {
		return ErrKVUnconfirmed
	}
	// Validate duplicate keys before decoding. Exact map keys avoid the
	// case-insensitive matching of JSON struct fields. Never log slot data.
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if scanJSONValue(decoder, false) != nil || requireJSONEOF(decoder) != nil || json.Unmarshal(body, dst) != nil {
		return ErrKVUnconfirmed
	}
	return nil
}
