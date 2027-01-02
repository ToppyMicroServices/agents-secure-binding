// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms"
	transport "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/cvms/api/grpc"
	pb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/log/service"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type receiver struct {
	ready chan error
}

func (r receiver) Run(ctx context.Context, _ string, send transport.SendFunc, _ credentials.AuthInfo) {
	// The sample CVMS peer sends a run request to every connected stream.
	r.ready <- send(&cvms.ServerStreamMessage{Message: &cvms.ServerStreamMessage_RunReq{
		RunReq: &cvms.ComputationRunReq{Id: "fixture"},
	}})
	<-ctx.Done()
}

func TestForwardWaitsForPeerHandoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	incoming := make(chan *cvms.ClientStreamMessage)
	lis := bufconn.Listen(65536)
	server := grpc.NewServer()
	ready := make(chan error, 1)
	cvms.RegisterServiceServer(server, transport.NewServer(incoming, receiver{ready: ready}))
	go func() { _ = server.Serve(lis) }()
	defer server.Stop()
	conn, err := grpc.NewClient("passthrough:///fixture", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := cvms.NewServiceClient(conn)
	stream, err := client.Process(ctx)
	if err != nil {
		t.Fatal(err)
	}

	select {
	case err := <-ready:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("missing control envelope")
	}
	q := make(chan *cvms.ClientStreamMessage, 2)
	collector := service.New(slog.Default(), client, q)
	ts := timestamppb.Now()
	if _, err = collector.SendEvent(ctx, &pb.EventEntry{EventType: "fixture", Timestamp: ts}); err != nil {
		t.Fatal(err)
	}
	if _, err = collector.SendLog(ctx, &pb.LogEntry{Message: "Received signal, shutting down...", Level: "INFO", Timestamp: ts}); err != nil {
		t.Fatal(err)
	}
	close(q)
	done := make(chan bool, 1)
	go func() { done <- forward(ctx, stream, q) }()
	for _, want := range []*cvms.ClientStreamMessage{
		{Message: &cvms.ClientStreamMessage_AgentEvent{AgentEvent: &cvms.AgentEvent{EventType: "fixture", Timestamp: ts}}},
		{Message: &cvms.ClientStreamMessage_AgentLog{AgentLog: &cvms.AgentLog{Message: "Received signal, shutting down...", Level: "INFO", Timestamp: ts}}},
	} {
		select {
		case got := <-incoming:
			if !proto.Equal(got, want) {
				t.Fatal("unexpected message or order")
			}
		case <-done:
			t.Fatal("finished before CVMS handoff")
		case <-ctx.Done():
			t.Fatal("missing message")
		}
	}
	if !<-done {
		t.Fatal("expected clean stream completion")
	}
}

type fixtureStream struct {
	cvms.Service_ProcessClient
	sendErr, closeErr, recvErr error
	sends                      int
	reply                      bool
}

func (s *fixtureStream) Send(*cvms.ClientStreamMessage) error {
	s.sends++
	if s.sends == 1 {
		return s.sendErr
	}
	return nil
}

func (s *fixtureStream) CloseSend() error { return s.closeErr }

func (s *fixtureStream) Recv() (*cvms.ServerStreamMessage, error) {
	if s.reply {
		s.reply = false
		return &cvms.ServerStreamMessage{}, nil
	}
	return nil, s.recvErr
}

func TestForwardRejectsUnconfirmedDelivery(t *testing.T) {
	failed := errors.New("synthetic")
	for name, stream := range map[string]*fixtureStream{
		"send then success":   {sendErr: failed, recvErr: io.EOF},
		"half close":          {closeErr: failed, recvErr: io.EOF},
		"peer status":         {recvErr: failed},
		"empty receive":       {},
		"error after control": {reply: true, recvErr: failed},
	} {
		t.Run(name, func(t *testing.T) {
			queue := make(chan *cvms.ClientStreamMessage, 2)
			queue <- &cvms.ClientStreamMessage{}
			queue <- &cvms.ClientStreamMessage{}
			close(queue)
			if forward(t.Context(), stream, queue) || stream.sends != 2 {
				t.Fatal("lost error or skipped remaining work")
			}
		})
	}
}
