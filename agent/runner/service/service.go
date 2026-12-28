// Copyright (c) Ultraviolet
// SPDX-License-Identifier: Apache-2.0
package service

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sync"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/algorithm"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/algorithm/binary"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/algorithm/docker"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/algorithm/python"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/algorithm/wasm"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events"
	pb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/runner"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	algoFilePermission = 0o700
)

var _ pb.ComputationRunnerServer = (*RunnerService)(nil)

var createAlgorithmFile = os.CreateTemp

type RunnerService struct {
	pb.UnimplementedComputationRunnerServer
	logger      *slog.Logger
	eventSvc    events.Service
	currentAlgo algorithm.Algorithm
	currentID   string
	running     bool
	cancelled   bool
	done        chan struct{}
	mu          sync.Mutex
}

func New(logger *slog.Logger, eventSvc events.Service) *RunnerService {
	return &RunnerService{
		logger:   logger,
		eventSvc: eventSvc,
	}
}

func (s *RunnerService) Run(ctx context.Context, req *pb.RunRequest) (*pb.RunResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("missing run request")
	}
	s.mu.Lock()
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if s.running {
		s.mu.Unlock()
		return &pb.RunResponse{
			ComputationId: req.ComputationId,
			Error:         "computation already running",
		}, nil
	}
	s.running = true
	s.cancelled = false
	s.currentID = req.ComputationId
	s.done = make(chan struct{})
	done := s.done
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.currentAlgo = nil
		s.currentID = ""
		s.running = false
		s.cancelled = false
		if s.done == done {
			close(done)
			s.done = nil
		}
		s.mu.Unlock()
	}()
	// A canceled RPC can reach this handler after Stop has already returned.
	// Once admitted, cancellation must also stop the exact algorithm instance
	// for this run. Join the callback before releasing the admission slot.
	cancellationDone := make(chan struct{})
	stopCancellation := context.AfterFunc(ctx, func() {
		defer close(cancellationDone)
		s.mu.Lock()
		if s.done != done {
			s.mu.Unlock()
			return
		}
		s.cancelled = true
		algo := s.currentAlgo
		s.mu.Unlock()
		if algo != nil {
			if err := algo.Stop(); err != nil {
				s.logger.Error("error stopping canceled computation", "error", err)
			}
		}
	})
	defer func() {
		if !stopCancellation() {
			<-cancellationDone
		}
	}()

	currentDir, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("error getting current directory: %v", err)
	}

	// Use a private per-run executable so preparation from one request cannot
	// overwrite or remove another request's code.
	f, err := createAlgorithmFile(currentDir, ".asb-algo-*")
	if err != nil {
		return nil, fmt.Errorf("error creating algorithm file: %v", err)
	}
	algoPath := f.Name()
	defer func() {
		if err := os.Remove(algoPath); err != nil && !os.IsNotExist(err) {
			s.logger.Warn("error removing algorithm file", "error", err)
		}
	}()
	if _, err := f.Write(req.Algorithm); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("error writing algorithm to file: %v", err)
	}
	if err := os.Chmod(algoPath, algoFilePermission); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("error changing file permissions: %v", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("error closing file: %v", err)
	}
	var algo algorithm.Algorithm

	switch req.AlgoType {
	case string(algorithm.AlgoTypeBin):
		algo = binary.NewAlgorithm(s.logger, s.eventSvc, algoPath, req.Args, req.ComputationId)
	case string(algorithm.AlgoTypePython):
		var requirementsFile string
		if len(req.Requirements) > 0 {
			fr, err := os.CreateTemp("", "requirements.txt")
			if err != nil {
				return nil, fmt.Errorf("error creating requirments file: %v", err)
			}
			defer func() {
				if err := os.Remove(fr.Name()); err != nil {
					s.logger.Warn("error removing requirements file", "error", err)
				}
			}()
			if _, err := fr.Write(req.Requirements); err != nil {
				_ = fr.Close()
				return nil, fmt.Errorf("error writing requirements to file: %v", err)
			}
			if err := fr.Close(); err != nil {
				return nil, fmt.Errorf("error closing file: %v", err)
			}
			requirementsFile = fr.Name()
		}
		// Assuming default python runtime if not specified in request (proto doesn't have runtime field yet)
		// We can add it or assume.
		runtime := python.PyRuntime
		algo = python.NewAlgorithm(s.logger, s.eventSvc, runtime, requirementsFile, algoPath, req.Args, req.ComputationId)
	case string(algorithm.AlgoTypeWasm):
		algo = wasm.NewAlgorithm(s.logger, s.eventSvc, req.Args, algoPath, req.ComputationId)
	case string(algorithm.AlgoTypeDocker):
		algo = docker.NewAlgorithm(s.logger, s.eventSvc, algoPath, req.ComputationId)
	default:
		return nil, fmt.Errorf("unsupported algorithm type: %s", req.AlgoType)
	}

	s.mu.Lock()
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if s.cancelled {
		s.mu.Unlock()
		return &pb.RunResponse{ComputationId: req.ComputationId, Error: algorithm.ErrStopped.Error()}, nil
	}
	s.currentAlgo = algo
	s.mu.Unlock()

	runErr := algo.Run()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := runErr; err != nil {
		// The private runner reply below carries the error details.
		s.logger.Error("computation failed")
		return &pb.RunResponse{
			ComputationId: req.ComputationId,
			Error:         err.Error(),
		}, nil
	}

	return &pb.RunResponse{
		ComputationId: req.ComputationId,
	}, nil
}

func (s *RunnerService) Stop(ctx context.Context, req *pb.StopRequest) (*emptypb.Empty, error) {
	s.mu.Lock()
	if !s.running && s.currentAlgo == nil {
		s.mu.Unlock()
		return &emptypb.Empty{}, nil
	}
	if req != nil && req.ComputationId != "" && s.currentID != "" && req.ComputationId != s.currentID {
		s.mu.Unlock()
		return nil, fmt.Errorf("computation %q is not running", req.ComputationId)
	}
	s.cancelled = true
	algo := s.currentAlgo
	done := s.done
	s.mu.Unlock()

	var stopErr error
	if algo != nil {
		stopErr = algo.Stop()
	}
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if stopErr != nil {
		return nil, stopErr
	}
	return &emptypb.Empty{}, nil
}
