// Copyright (c) Ultraviolet
// SPDX-License-Identifier: Apache-2.0
package events

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events"
	logpb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log"
	logclient "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc/log"
)

type adapter struct {
	ctx       context.Context
	onFailure func()
	client    logclient.Client
	svc       string
}

func NewAdapter(client logclient.Client, svc string) events.Service {
	return NewAdapterWithContext(context.Background(), client, svc, nil)
}

// NewAdapterWithContext binds synchronous sends to the delivery lifetime.
// onFailure, if supplied, must be safe for concurrent use.
func NewAdapterWithContext(ctx context.Context, client logclient.Client, svc string, onFailure func()) events.Service {
	return &adapter{
		ctx:       ctx,
		onFailure: onFailure,
		client:    client,
		svc:       svc,
	}
}

func (a *adapter) SendEvent(cmpID, event, status string, details json.RawMessage) {
	if a.client == nil || a.client.SendEvent(a.ctx, &logpb.EventEntry{
		EventType:     event,
		ComputationId: cmpID,
		Details:       details,
		Originator:    a.svc,
		Status:        status,
	}) != nil {
		if a.onFailure != nil {
			a.onFailure()
		}
		slog.Error("failed to send event to log-forwarder")
	}
}
