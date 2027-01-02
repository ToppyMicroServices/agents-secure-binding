// Copyright (c) Ultraviolet
// SPDX-License-Identifier: Apache-2.0
package log

import (
	"context"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type Client interface {
	SendLog(ctx context.Context, entry *log.LogEntry) error
	SendEvent(ctx context.Context, entry *log.EventEntry) error
	Close() error
}

type client struct {
	conn   *grpc.ClientConn
	client log.LogCollectorClient
}

func NewClient(socketPath string) (Client, error) {
	conn, err := grpc.NewClient("unix://"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}

	return &client{
		conn:   conn,
		client: log.NewLogCollectorClient(conn),
	}, nil
}

func (c *client) Close() error {
	return c.conn.Close()
}

func (c *client) SendLog(ctx context.Context, entry *log.LogEntry) error {
	if entry.Timestamp == nil {
		entry.Timestamp = timestamppb.Now()
	}

	return sendWithRetry(ctx, func(attempt context.Context) error {
		_, err := c.client.SendLog(attempt, entry)
		return err
	})
}

func (c *client) SendEvent(ctx context.Context, entry *log.EventEntry) error {
	if entry.Timestamp == nil {
		entry.Timestamp = timestamppb.Now()
	}

	return sendWithRetry(ctx, func(attempt context.Context) error {
		_, err := c.client.SendEvent(attempt, entry)
		return err
	})
}

func sendWithRetry(ctx context.Context, send func(context.Context) error) error {
	const retries = 10
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return status.FromContextError(err).Err()
		}

		callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := send(callCtx)
		cancel()
		if err == nil || attempt == retries {
			return err
		}

		// Preserve the existing immediate final retry after the tenth call.
		if attempt < retries-1 {
			backoff := min(100*time.Millisecond<<uint(attempt), 2*time.Second)
			select {
			case <-ctx.Done():
				return status.FromContextError(ctx.Err()).Err()
			case <-time.After(backoff):
			}
		}
	}
}
