// Copyright (c) Ultraviolet
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	sync "sync"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/algorithm"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/algorithm/docker"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/events"
	runnerpb "github.com/ToppyMicroServices/agents-secure-binding/v2/agent/runner"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/statemachine"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/internal/errors"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/attestation"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/attestation/vtpm"
	attestation_client "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc/attestation"
	runner_client "github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/clients/grpc/runner"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/pkg/oci"
	"golang.org/x/crypto/sha3"
	"google.golang.org/grpc/metadata"
)

const resourceTypeAlgorithm = "algorithm"

var _ Service = (*agentService)(nil)

//go:generate stringer -type=AgentState
type AgentState int

const (
	Idle AgentState = iota
	ReceivingManifest
	ReceivingAlgorithm
	ReceivingData
	Running
	ConsumingResults
	Complete
	Failed
)

//go:generate stringer -type=AgentEvent
type AgentEvent int

const (
	Start AgentEvent = iota
	ManifestReceived
	AlgorithmReceived
	DataReceived
	RunComplete
	ResultsConsumed
	RunFailed
)

//go:generate stringer -type=Status
type Status uint8

const (
	IdleState Status = iota
	InProgress
	Ready
	Completed
	Terminated
	Warning
	Starting
)

const (
	algoFilePermission    = 0o700
	datasetFilePermission = 0o600
	remoteDownloadTimeout = 5 * time.Minute
)

var (
	ImaMeasurementsFilePath = "/sys/kernel/security/integrity/ima/ascii_runtime_measurements"
	ImaPcrIndex             = 10
)

var (
	// ErrMalformedEntity indicates malformed entity specification (e.g.
	// invalid username or password).
	ErrMalformedEntity = errors.New("malformed entity specification")
	// ErrUnauthorizedAccess indicates missing or invalid credentials provided
	// when accessing a protected resource.
	ErrUnauthorizedAccess = errors.New("missing or invalid credentials provided")
	// ErrUndeclaredAlgorithm indicates algorithm was not declared in computation manifest.
	ErrUndeclaredDataset = errors.New("dataset not declared in computation manifest")
	// ErrAllManifestItemsReceived indicates no new computation manifest items expected.
	ErrAllManifestItemsReceived = errors.New("all expected manifest Items have been received")
	// ErrUndeclaredConsumer indicates the consumer requesting results in not declared in computation manifest.
	ErrUndeclaredConsumer = errors.New("result consumer is undeclared in computation manifest")
	// ErrResultsNotReady indicates the computation results are not ready.
	ErrResultsNotReady = errors.New("computation results are not yet ready")
	// ErrStateNotReady agent received a request in the wrong state.
	ErrStateNotReady = errors.New("agent not expecting this operation in the current state")
	// ErrHashMismatch provided algorithm/dataset does not match hash in manifest.
	ErrHashMismatch = errors.New("malformed data, hash does not match manifest")
	// ErrFileNameMismatch provided dataset filename does not match filename in manifest.
	ErrFileNameMismatch = errors.New("malformed data, filename does not match manifest")
	// ErrUnsafeDatasetFilename indicates a dataset filename would escape the dataset directory.
	ErrUnsafeDatasetFilename = errors.New("malformed data, unsafe dataset filename")
	// ErrDatasetDecompressionMismatch indicates the upload option conflicts with the manifest.
	ErrDatasetDecompressionMismatch = errors.New("dataset decompression option does not match manifest")
	// ErrAllResultsConsumed indicates all results have been consumed.
	ErrAllResultsConsumed = errors.New("all results have been consumed by declared consumers")
	// ErrAttestationFailed attestation failed.
	ErrAttestationFailed = errors.New("failed to get raw quote")
	// ErrAttestationVTpmFailed vTPM attestation failed.
	ErrAttestationVTpmFailed = errors.New("failed to get vTPM quote")
	// ErrFetchAzureToken azure token fetch failed.
	ErrFetchAzureToken = errors.New("failed to get azure token")
	// ErrAttType indicates that the attestation type that is requested does not exist or is not supported.
	ErrAttestationType = errors.New("attestation type does not exist or is not supported")
)

// Service specifies an API that must be fullfiled by the domain service
// implementation, and all of its decorators (e.g. logging & metrics).
type Service interface {
	InitComputation(ctx context.Context, cmp Computation) error
	StopComputation(ctx context.Context) error
	Algo(ctx context.Context, algorithm Algorithm) error
	Data(ctx context.Context, dataset Dataset) error
	Result(ctx context.Context) ([]byte, error)
	Attestation(ctx context.Context, reportData [vtpm.SEVNonce]byte, nonce [vtpm.Nonce]byte, attType attestation.PlatformType) ([]byte, error)
	IMAMeasurements(ctx context.Context) ([]byte, []byte, error)
	AzureAttestationToken(ctx context.Context, nonce [vtpm.Nonce]byte) ([]byte, error)
	State() string
}

type OCIClient interface {
	PullAndDecrypt(ctx context.Context, source oci.ResourceSource, destDir string) error
	ToDockerArchive(ctx context.Context, ociDir, destFile string) error
}

type agentService struct {
	mu                sync.Mutex
	lifecycleMu       sync.Mutex // Serializes Stop; cancellation never waits for mu.
	lifecycleDone     <-chan struct{}
	ctx               context.Context
	parentCtx         context.Context
	computation       Computation // Holds the current computation request details.
	runnerClient      runner_client.Client
	algoType          string
	algoArgs          []string
	algoRequirements  []byte
	algoReceived      bool
	result            []byte                    // Stores the result of the computation.
	sm                statemachine.StateMachine // Manages the state transitions of the agent service.
	runError          error                     // Stores any error encountered during the computation run.
	eventSvc          events.Service            // Service for publishing events related to computation.
	attestationClient attestation_client.Client // Client for attestation service.
	logger            *slog.Logger              // Logger for the agent service.
	resultsConsumed   bool                      // Indicates if the results have been consumed.
	cancel            context.CancelFunc        // Cancels the computation context.
	vmpl              int                       // VMPL at which the Agent is running.
	ociClient         OCIClient
}

var _ Service = (*agentService)(nil)

// New instantiates the agent service implementation.
func New(ctx context.Context, logger *slog.Logger, eventSvc events.Service, attestationClient attestation_client.Client, runnerClient runner_client.Client, vmlp int) Service {
	sm := statemachine.NewSynchronous(Idle)
	parentCtx := ctx
	ctx, cancel := context.WithCancel(ctx)
	svc := &agentService{
		ctx:               ctx,
		parentCtx:         parentCtx,
		sm:                sm,
		eventSvc:          eventSvc,
		attestationClient: attestationClient,
		runnerClient:      runnerClient,
		logger:            logger,
		cancel:            cancel,
		vmpl:              vmlp,
	}

	workDir := filepath.Join(os.TempDir(), "agents-secure-binding-oci")
	skopeoClient, err := oci.NewSkopeoClient(workDir)
	if err != nil {
		logger.Warn("failed to create Skopeo client", "error", err)
	}
	svc.ociClient = skopeoClient

	transitions := []statemachine.Transition{
		{From: Idle, Event: Start, To: ReceivingManifest},
		{From: ReceivingManifest, Event: ManifestReceived, To: ReceivingAlgorithm},
	}

	transitions = append(transitions, []statemachine.Transition{
		{From: ReceivingAlgorithm, Event: RunFailed, To: Failed},
		{From: ReceivingData, Event: RunFailed, To: Failed},
		{From: Running, Event: RunComplete, To: ConsumingResults},
		{From: Running, Event: RunFailed, To: Failed},
		{From: ConsumingResults, Event: ResultsConsumed, To: Complete},
	}...)

	for _, t := range transitions {
		sm.AddTransition(t)
	}

	svc.startLifecycle(ctx)
	return svc
}

// Apply Start before the caller can use this lifetime. Only the error
// observer and state actions depend on goroutine scheduling.
func (as *agentService) startLifecycle(ctx context.Context) {
	as.setLifecycleActions(ctx)
	sm := as.sm
	sm.SendEvent(Start)
	done := make(chan struct{})
	as.lifecycleDone = done
	go func() {
		defer close(done)
		if err := sm.Start(ctx); err != nil {
			as.logger.Error(err.Error())
		}
	}()
}

// Bind each scheduled action to its computation lifetime. A goroutine queued
// before Reset may first run after a new manifest has already been accepted.
func (as *agentService) setLifecycleActions(ctx context.Context) {
	as.sm.SetAction(ReceivingAlgorithm, func(state statemachine.State) {
		as.downloadAlgorithmForContext(ctx, state)
	})
	as.sm.SetAction(ReceivingData, func(state statemachine.State) {
		as.downloadDatasetsForContext(ctx, state)
	})
	as.sm.SetAction(Running, func(state statemachine.State) {
		as.runComputationForContext(ctx, state)
	})
	for state, status := range map[AgentState]string{
		ConsumingResults: Ready.String(), Complete: Completed.String(), Failed: Failed.String(),
	} {
		as.sm.SetAction(state, func(state statemachine.State) {
			as.mu.Lock()
			defer as.mu.Unlock()
			if as.ctx == ctx && ctx.Err() == nil {
				as.publishEvent(status)(state)
			}
		})
	}
}

func (as *agentService) State() string {
	return as.sm.GetState().String()
}

func (as *agentService) InitComputation(ctx context.Context, cmp Computation) error {
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.sm.GetState() != ReceivingManifest || (as.ctx != nil && as.ctx.Err() != nil) {
		return ErrStateNotReady
	}
	defer as.sm.SendEvent(ManifestReceived)

	as.computation = cmp

	// Debug: Log manifest details
	as.logger.Info("received computation manifest",
		"computation_id", cmp.ID,
		"kbs_enabled", cmp.KBS.Enabled,
		"kbs_url", cmp.KBS.URL,
		"algo_has_source", cmp.Algorithm.Source != nil,
		"dataset_count", len(cmp.Datasets))

	if cmp.Algorithm.Source != nil {
		as.logger.Info("algorithm remote source configured",
			"url", cmp.Algorithm.Source.URL,
			"kbs_resource_path", cmp.Algorithm.Source.KBSResourcePath)
	} else {
		as.logger.Info("algorithm remote source NOT configured - will wait for direct upload")
	}

	if cmp.KBS.Enabled {
		as.logger.Info("KBS is ENABLED", "url", cmp.KBS.URL)
	} else {
		as.logger.Info("KBS is NOT ENABLED")
	}

	for i, d := range cmp.Datasets {
		if d.Source != nil {
			as.logger.Info("dataset remote source configured",
				"index", i,
				"filename", d.Filename,
				"url", d.Source.URL,
				"kbs_resource_path", d.Source.KBSResourcePath)
		}
	}

	transitions := []statemachine.Transition{}

	if len(cmp.Datasets) == 0 {
		transitions = append(transitions, statemachine.Transition{From: ReceivingAlgorithm, Event: AlgorithmReceived, To: Running})
	} else {
		transitions = append(transitions, statemachine.Transition{From: ReceivingAlgorithm, Event: AlgorithmReceived, To: ReceivingData})
		transitions = append(transitions, statemachine.Transition{From: ReceivingData, Event: DataReceived, To: Running})
	}

	for _, t := range transitions {
		as.sm.AddTransition(t)
	}

	return nil
}

//nolint:contextcheck // The next computation inherits the service lifetime, not the stop request.
func (as *agentService) StopComputation(ctx context.Context) error {
	as.lifecycleMu.Lock()
	defer as.lifecycleMu.Unlock()
	// Downloads hold mu while publishing their result. Cancel first so a
	// stalled pull can release that lock before cleanup and reset.
	if as.cancel != nil {
		as.cancel()
	}
	as.mu.Lock()
	defer as.mu.Unlock()

	if _, err := as.runnerClient.Stop(ctx, &runnerpb.StopRequest{ComputationId: as.computation.ID}); err != nil {
		return fmt.Errorf("failed to stop runner: %w", err)
	}
	// The caller clears the shared diagnostic ID on success. Join only the
	// error observer, never actions that may need mu. Keep a timed-out
	// lifetime canceled and retryable, without admitting another manifest.
	if as.lifecycleDone != nil {
		select {
		case <-as.lifecycleDone:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if as.parentCtx != nil && as.parentCtx.Err() != nil {
		return as.parentCtx.Err()
	}
	as.eventSvc.SendEvent(as.computation.ID, "Stopped", "Stopped", json.RawMessage{})

	if err := os.RemoveAll(algorithm.DatasetsDir); err != nil {
		return fmt.Errorf("error removing datasets directory: %v", err)
	}

	if err := os.RemoveAll(algorithm.ResultsDir); err != nil {
		return fmt.Errorf("error removing results directory: %v", err)
	}

	if err := os.Remove("algo"); err != nil && !os.IsNotExist(err) {
		as.logger.Warn("error removing algorithm file", "error", err)
	}

	as.sm.Reset(Idle)

	as.computation = Computation{}
	as.algoReceived = false
	as.algoType = ""
	as.algoArgs = nil
	as.algoRequirements = nil
	as.result = nil
	as.runError = nil
	as.resultsConsumed = false

	parentCtx := as.parentCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	lifecycleCtx, cancel := context.WithCancel(parentCtx)
	as.ctx = lifecycleCtx
	as.cancel = cancel
	as.startLifecycle(lifecycleCtx)

	return nil
}

func datasetFilePath(filename string) (string, error) {
	name := strings.TrimSpace(filename)
	if name == "" {
		return "", ErrUnsafeDatasetFilename
	}
	cleanName := filepath.Clean(name)
	if cleanName != name || cleanName == "." || filepath.IsAbs(cleanName) || cleanName != filepath.Base(cleanName) {
		return "", ErrUnsafeDatasetFilename
	}

	root, err := filepath.Abs(algorithm.DatasetsDir)
	if err != nil {
		return "", err
	}
	target := filepath.Join(root, cleanName)
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return "", err
	}
	if rel == "." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || rel == ".." || filepath.IsAbs(rel) {
		return "", ErrUnsafeDatasetFilename
	}
	return target, nil
}

func ensurePrivateDirectory(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("private path is not a directory")
	}
	return os.Chmod(path, 0o700)
}

func writePrivateFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tempPath := f.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}

func normalizedAlgorithmType(algoType string) string {
	if algoType == "" {
		return string(algorithm.AlgoTypeBin)
	}
	return algoType
}

func algorithmCommitment(algoType string, args []string, program, requirements []byte) [32]byte {
	return AlgorithmCommitment(algoType, args, program, requirements)
}

func algorithmCommitmentMatches(expected [32]byte, algoType string, args []string, program, requirements []byte) bool {
	return algorithmCommitment(algoType, args, program, requirements) == expected
}

// downloadAlgorithmIfRemote automatically downloads the algorithm if it has a remote source.
// This is called as an action when entering the ReceivingAlgorithm state.
func (as *agentService) downloadAlgorithmIfRemote(state statemachine.State) {
	as.downloadAlgorithmForContext(nil, state)
}

//nolint:contextcheck // Scheduled actions use the current computation context stored on the service.
func (as *agentService) downloadAlgorithmForContext(expectedCtx context.Context, state statemachine.State) {
	as.mu.Lock()
	defer as.mu.Unlock()
	if expectedCtx != nil && (as.ctx != expectedCtx || expectedCtx.Err() != nil) {
		return
	}
	as.publishEvent(InProgress.String())(state)

	// Debug: Log decision point
	as.logger.Info("checking if algorithm should be downloaded automatically",
		"algo_has_source", as.computation.Algorithm.Source != nil,
		"kbs_enabled", as.computation.KBS.Enabled)

	// Check if algorithm should be downloaded from remote source
	if as.computation.Algorithm.Source != nil && as.computation.KBS.Enabled {
		as.logger.Info("downloading algorithm from remote source",
			"url", as.computation.Algorithm.Source.URL,
			"kbs_resource_path", as.computation.Algorithm.Source.KBSResourcePath)

		ctx, cancel := as.remoteContext()
		defer cancel()

		res, err := as.downloadAndDecryptResource(ctx, as.computation.Algorithm.Source, resourceTypeAlgorithm)
		if err != nil {
			if as.ctx != nil && as.ctx.Err() != nil {
				return
			}
			as.runError = fmt.Errorf("failed to download and decrypt algorithm: %w", err)
			as.logger.Error(as.runError.Error())
			as.sm.SendEvent(RunFailed)
			return
		}
		defer func() {
			if err := res.Close(); err != nil {
				as.logger.Warn("failed to remove private OCI workspace", "error", err)
			}
		}()

		if err := ctx.Err(); err != nil {
			return
		}
		algoType := normalizedAlgorithmType(as.computation.Algorithm.AlgoType)
		if !algorithmCommitmentMatches(as.computation.Algorithm.Hash, algoType, as.computation.Algorithm.AlgoArgs, res.Data, res.Requirements) {
			hash := algorithmCommitment(algoType, as.computation.Algorithm.AlgoArgs, res.Data, res.Requirements)
			as.runError = fmt.Errorf("algorithm execution-bundle hash mismatch: expected %x, got %x", as.computation.Algorithm.Hash, hash)
			as.logger.Error(as.runError.Error())
			as.sm.SendEvent(RunFailed)
			return
		}

		// Write algorithm to file
		currentDir, err := os.Getwd()
		if err != nil {
			as.runError = fmt.Errorf("error getting current directory: %w", err)
			as.logger.Error(as.runError.Error())
			as.sm.SendEvent(RunFailed)
			return
		}

		if err := ensurePrivateDirectory(algorithm.DatasetsDir); err != nil {
			as.runError = fmt.Errorf("error creating datasets directory: %w", err)
			as.logger.Error(as.runError.Error())
			as.sm.SendEvent(RunFailed)
			return
		}
		if err := writePrivateFile(filepath.Join(currentDir, "algo"), res.Data, algoFilePermission); err != nil {
			as.runError = fmt.Errorf("error creating algorithm file: %w", err)
			as.logger.Error(as.runError.Error())
			as.sm.SendEvent(RunFailed)
			return
		}

		as.algoReceived = true
		as.algoRequirements = append([]byte(nil), res.Requirements...)

		as.algoType = algoType
		as.algoArgs = as.computation.Algorithm.AlgoArgs

		as.logger.Info("algorithm downloaded and saved successfully", "type", as.algoType, "has_requirements", len(res.Requirements) > 0)
		as.sm.SendEvent(AlgorithmReceived)
	} else {
		// If no remote source, do nothing - wait for direct upload via Algo() RPC call
		as.logger.Info("algorithm automatic download not triggered, waiting for direct upload",
			"reason", "no remote source or KBS not enabled")
	}
}

// downloadDatasetsIfRemote automatically downloads datasets that have remote sources.
// This is called as an action when entering the ReceivingData state.
func (as *agentService) downloadDatasetsIfRemote(state statemachine.State) {
	as.downloadDatasetsForContext(nil, state)
}

//nolint:contextcheck // Scheduled actions use the current computation context stored on the service.
func (as *agentService) downloadDatasetsForContext(expectedCtx context.Context, state statemachine.State) {
	as.mu.Lock()
	defer as.mu.Unlock()
	if expectedCtx != nil && (as.ctx != expectedCtx || expectedCtx.Err() != nil) {
		return
	}
	as.publishEvent(InProgress.String())(state)

	// Check if any datasets should be downloaded from remote sources
	hasRemoteDatasets := false
	for _, d := range as.computation.Datasets {
		if d.Source != nil && as.computation.KBS.Enabled {
			hasRemoteDatasets = true
			break
		}
	}

	if !hasRemoteDatasets {
		// No remote datasets, wait for direct uploads via Data() RPC calls
		return
	}
	if err := ensurePrivateDirectory(algorithm.DatasetsDir); err != nil {
		as.runError = fmt.Errorf("error creating datasets directory: %w", err)
		as.logger.Error(as.runError.Error())
		as.sm.SendEvent(RunFailed)
		return
	}

	// Download all remote datasets within the current computation lifetime.
	ctx, cancel := as.remoteContext()
	defer cancel()
	for i := len(as.computation.Datasets) - 1; i >= 0; i-- {
		d := as.computation.Datasets[i]
		if d.Source != nil && as.computation.KBS.Enabled {
			as.logger.Info("downloading dataset from remote source", "filename", d.Filename)

			res, err := as.downloadAndDecryptResource(ctx, d.Source, "dataset")
			if err != nil {
				if as.ctx != nil && as.ctx.Err() != nil {
					return
				}
				as.runError = fmt.Errorf("failed to download and decrypt dataset %s: %w", d.Filename, err)
				as.logger.Error(as.runError.Error())
				as.sm.SendEvent(RunFailed)
				return
			}
			defer func(resource *DecryptedResource) {
				if err := resource.Close(); err != nil {
					as.logger.Warn("failed to remove private OCI workspace", "error", err)
				}
			}(res)

			if err := ctx.Err(); err != nil {
				return
			}
			// Verify hash
			hash := sha3.Sum256(res.Data)
			if hash != d.Hash {
				as.runError = fmt.Errorf("dataset %s hash mismatch: expected %x, got %x", d.Filename, d.Hash, hash)
				as.logger.Error(as.runError.Error())
				as.sm.SendEvent(RunFailed)
				return
			}

			if d.Decompress {
				if err := internal.UnzipFromMemoryContext(ctx, res.Data, algorithm.DatasetsDir); err != nil {
					as.runError = fmt.Errorf("failed to unzip dataset %s: %w", d.Filename, err)
					as.logger.Error(as.runError.Error())
					as.sm.SendEvent(RunFailed)
					return
				}
			} else {
				datasetPath, err := datasetFilePath(d.Filename)
				if err != nil {
					as.runError = err
					as.logger.Error("error validating dataset filename", "error", err, "filename", d.Filename)
					as.sm.SendEvent(RunFailed)
					return
				}
				if err := writePrivateFile(datasetPath, res.Data, datasetFilePermission); err != nil {
					as.runError = fmt.Errorf("error creating dataset file: %w", err)
					as.logger.Error("error creating dataset file", "error", err, "filename", d.Filename)
					as.sm.SendEvent(RunFailed)
					return
				}
			}

			// Remove from pending datasets
			as.computation.Datasets = slices.Delete(as.computation.Datasets, i, i+1)
			as.logger.Info("dataset downloaded and saved successfully", "filename", d.Filename)
		}
	}

	// If all datasets are downloaded, send DataReceived event
	if len(as.computation.Datasets) == 0 {
		as.logger.Info("all datasets downloaded successfully")
		as.sm.SendEvent(DataReceived)
	}
	// Otherwise, wait for remaining datasets to be uploaded via Data() RPC calls
}

// DecryptedResource holds the data and metadata of a downloaded and decrypted resource.
type DecryptedResource struct {
	Data         []byte
	Requirements []byte
	SourceDir    string
	workspace    string
}

// Close removes the private plaintext workspace owned by this resource.
// It is safe to call more than once.
func (r *DecryptedResource) Close() error {
	if r == nil || r.workspace == "" {
		return nil
	}
	workspace := r.workspace
	r.workspace = ""
	return os.RemoveAll(workspace)
}

func (as *agentService) remoteContext() (context.Context, context.CancelFunc) {
	ctx := as.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, remoteDownloadTimeout)
}

// downloadAndDecryptResource binds download and extraction to both the caller
// and the current computation, with a finite download deadline.
//
//nolint:contextcheck // The computation context additionally cancels the caller-derived download context.
func (as *agentService) downloadAndDecryptResource(ctx context.Context, source *ResourceSource, resourceType string) (*DecryptedResource, error) {
	ctx, cancel := context.WithTimeout(ctx, remoteDownloadTimeout)
	defer cancel()
	if as.ctx != nil {
		stop := context.AfterFunc(as.ctx, cancel)
		defer stop()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Determine source type
	sourceType := source.Type
	if sourceType == "" {
		// Infer from URL
		if strings.HasPrefix(source.URL, "docker://") || strings.HasPrefix(source.URL, "oci:") {
			sourceType = "oci-image"
		} else {
			return nil, fmt.Errorf("unsupported source URL format: %s (use oci-image type)", source.URL)
		}
	}

	switch sourceType {
	case "oci-image":
		return as.downloadAndDecryptOCIImage(ctx, source, resourceType)
	default:
		return nil, fmt.Errorf("unsupported source type: %s", sourceType)
	}
}

// downloadAndDecryptOCIImage downloads and decrypts an OCI image using Skopeo and CoCo Keyprovider.
func (as *agentService) downloadAndDecryptOCIImage(ctx context.Context, source *ResourceSource, resourceType string) (*DecryptedResource, error) {
	// Docker execution is disabled. Reject its resource before pulling or
	// converting an image into an unbounded archive on disk.
	if resourceType == resourceTypeAlgorithm && as.computation.Algorithm.AlgoType == string(algorithm.AlgoTypeDocker) {
		return nil, docker.ErrDockerAlgorithmDisabled
	}
	as.logger.Info(fmt.Sprintf("downloading OCI image (url=%s encrypted=%t kbs_path=%s)",
		source.URL, source.Encrypted, source.KBSResourcePath))

	// Create Skopeo client
	if as.ociClient == nil {
		return nil, fmt.Errorf("OCI client not initialized")
	}

	// Create OCI resource source
	ociSource := oci.ResourceSource{
		Type:            oci.ResourceTypeOCIImage,
		URI:             source.URL,
		Encrypted:       source.Encrypted,
		KBSResourcePath: source.KBSResourcePath,
	}

	// Pull and decrypt into an operation-private directory. The returned
	// resource owns this plaintext workspace and every caller must close it.
	workspace, err := os.MkdirTemp("", "agents-secure-binding-oci-")
	if err != nil {
		return nil, fmt.Errorf("failed to create private OCI workspace: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(workspace)
		}
	}()
	destDir := filepath.Join(workspace, "image")
	if err := as.ociClient.PullAndDecrypt(ctx, ociSource, destDir); err != nil {
		return nil, fmt.Errorf("failed to pull and decrypt OCI image: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	as.logger.Info("OCI image downloaded and decrypted", "dest", destDir)

	// Extract algorithm file from OCI layers
	extractDir := filepath.Join(workspace, "extracted")
	var algorithmPath string
	var requirementsPath string

	var files []string
	if resourceType == resourceTypeAlgorithm {
		algorithmPath, requirementsPath, err = oci.ExtractAlgorithm(ctx, as.logger, destDir, extractDir, as.computation.Algorithm.AlgoType)
		if err != nil {
			return nil, fmt.Errorf("failed to extract algorithm from OCI image: %w", err)
		}
		if err := validateSingleFileAlgorithmPackage(extractDir, algorithmPath, requirementsPath); err != nil {
			return nil, err
		}
		as.logger.Info("algorithm extracted from OCI image", "path", algorithmPath)
		files = []string{algorithmPath}
	} else {
		// Assume dataset
		files, err = oci.ExtractDatasetContext(ctx, destDir, extractDir)
		if err != nil || len(files) == 0 {
			return nil, fmt.Errorf("failed to extract dataset from OCI image: %w", err)
		}
		// Set algorithmPath to the first file for SourceDir calculation later
		algorithmPath = files[0]
		as.logger.Info("dataset extracted from OCI image", "num_files", len(files))
	}

	// Determine which path to hash based on extraction results
	var hashPath string
	// For algorithms, we always hash the specific algorithm file found.
	// For datasets, if there's only one file, hash it directly.
	// If multiple files, hash the directory (which zips it).
	if len(files) == 1 {
		hashPath = files[0]
	} else {
		hashPath = extractDir
	}

	// Calculate digest (matches internal.Checksum logic)
	var resourceData []byte
	if resourceType == resourceTypeAlgorithm {
		resourceData, err = internal.ReadFileBounded(ctx, hashPath, 512<<20)
	} else {
		resourceData, _, err = internal.DigestContext(ctx, hashPath)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to calculate resource digest: %w", err)
	}

	// Read requirements file if found (only for algorithms)
	var reqData []byte
	if resourceType == resourceTypeAlgorithm {
		if requirementsPath != "" {
			reqData, err = internal.ReadFileBounded(ctx, requirementsPath, 64<<20)
			if err != nil {
				return nil, fmt.Errorf("failed to read requirements file: %w", err)
			} else {
				as.logger.Info("requirements.txt loaded", "size", len(reqData))
			}
		} else {
			// Fallback: check if requirements.txt exists in the same directory as the algorithm
			reqPath := filepath.Join(filepath.Dir(algorithmPath), "requirements.txt")
			if data, err := internal.ReadFileBounded(ctx, reqPath, 64<<20); err == nil {
				reqData = data
				as.logger.Info("found requirements.txt via fallback", "size", len(data))
			} else if !os.IsNotExist(err) {
				return nil, fmt.Errorf("failed to read fallback requirements file: %w", err)
			}
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	as.logger.Info("resource loaded from OCI", "type", resourceType, "size", len(resourceData), "hash_path", hashPath)

	cleanup = false
	return &DecryptedResource{
		Data:         resourceData,
		Requirements: reqData,
		SourceDir:    extractDir,
		workspace:    workspace,
	}, nil
}

func validateSingleFileAlgorithmPackage(root, algorithmPath, requirementsPath string) error {
	allowed := map[string]struct{}{filepath.Clean(algorithmPath): {}}
	if requirementsPath != "" {
		allowed[filepath.Clean(requirementsPath)] = struct{}{}
	}
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if _, ok := allowed[filepath.Clean(path)]; !ok {
			return fmt.Errorf("OCI algorithm package contains unsupported runtime file %q; only one program and optional requirements.txt are committed", path)
		}
		return nil
	})
}

func (as *agentService) Algo(ctx context.Context, algo Algorithm) error {
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.sm.GetState() != ReceivingAlgorithm || (as.ctx != nil && as.ctx.Err() != nil) {
		return ErrStateNotReady
	}
	if as.algoReceived {
		return ErrAllManifestItemsReceived
	}

	var algoData []byte
	var requirements []byte

	// Check if algorithm should be downloaded from remote source
	if as.computation.Algorithm.Source != nil && as.computation.KBS.Enabled {
		as.logger.Info("downloading algorithm from remote source")

		res, err := as.downloadAndDecryptResource(ctx, as.computation.Algorithm.Source, resourceTypeAlgorithm)
		if err != nil {
			return fmt.Errorf("failed to download and decrypt algorithm: %w", err)
		}
		defer func() {
			if err := res.Close(); err != nil {
				as.logger.Warn("failed to remove private OCI workspace", "error", err)
			}
		}()

		algoData = res.Data
		requirements = res.Requirements
	} else {
		// Use directly uploaded algorithm
		algoData = algo.Algorithm
		requirements = algo.Requirements
	}

	expectedType := normalizedAlgorithmType(as.computation.Algorithm.AlgoType)
	receivedType := normalizedAlgorithmType(algorithm.AlgorithmTypeFromContext(ctx))
	receivedArgs := algorithm.AlgorithmArgsFromContext(ctx)
	if receivedType != expectedType || !slices.Equal(receivedArgs, as.computation.Algorithm.AlgoArgs) {
		return ErrHashMismatch
	}
	if !algorithmCommitmentMatches(as.computation.Algorithm.Hash, expectedType, as.computation.Algorithm.AlgoArgs, algoData, requirements) {
		return ErrHashMismatch
	}

	currentDir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("error getting current directory: %v", err)
	}

	if err := ensurePrivateDirectory(algorithm.DatasetsDir); err != nil {
		return fmt.Errorf("error creating datasets directory: %v", err)
	}
	if err := writePrivateFile(filepath.Join(currentDir, "algo"), algoData, algoFilePermission); err != nil {
		return fmt.Errorf("error creating algorithm file: %v", err)
	}

	as.algoType = expectedType
	as.algoArgs = append([]string(nil), as.computation.Algorithm.AlgoArgs...)
	as.algoRequirements = append([]byte(nil), requirements...)
	as.algoReceived = true

	if as.algoReceived {
		as.sm.SendEvent(AlgorithmReceived)
	}

	return nil
}

func (as *agentService) Data(ctx context.Context, dataset Dataset) error {
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.sm.GetState() != ReceivingData || (as.ctx != nil && as.ctx.Err() != nil) {
		return ErrStateNotReady
	}
	if len(as.computation.Datasets) == 0 {
		return ErrAllManifestItemsReceived
	}

	var datasetData []byte
	var datasetFilename string

	// Check if any dataset should be downloaded from remote source
	matchedIndex := -1
	for i, d := range as.computation.Datasets {
		if d.Source != nil && as.computation.KBS.Enabled {
			as.logger.Info("downloading dataset from remote source", "filename", d.Filename)

			downloadedData, err := as.downloadAndDecryptResource(ctx, d.Source, "dataset")
			if err != nil {
				return fmt.Errorf("failed to download and decrypt dataset: %w", err)
			}
			defer func(resource *DecryptedResource) {
				if err := resource.Close(); err != nil {
					as.logger.Warn("failed to remove private OCI workspace", "error", err)
				}
			}(downloadedData)

			datasetData = downloadedData.Data
			datasetFilename = d.Filename
			matchedIndex = i
			break
		}
	}

	// If no remote dataset, use uploaded dataset
	if matchedIndex == -1 {
		datasetData = dataset.Dataset
		datasetFilename = dataset.Filename
	}

	hash := sha3.Sum256(datasetData)

	matched := false
	for i, d := range as.computation.Datasets {
		if hash == d.Hash {
			if d.Filename != "" && d.Filename != datasetFilename {
				return ErrFileNameMismatch
			}
			if matchedIndex == -1 {
				if values := metadata.ValueFromIncomingContext(ctx, DecompressKey); len(values) > 0 &&
					(len(values) != 1 || values[0] != fmt.Sprintf("%t", d.Decompress)) {
					return ErrDatasetDecompressionMismatch
				}
			}

			if err := ensurePrivateDirectory(algorithm.DatasetsDir); err != nil {
				return fmt.Errorf("error creating datasets directory: %v", err)
			}
			if d.Decompress {
				if err := internal.UnzipFromMemoryContext(ctx, datasetData, algorithm.DatasetsDir); err != nil {
					return fmt.Errorf("error decompressing dataset: %v", err)
				}
			} else {
				datasetPath, err := datasetFilePath(datasetFilename)
				if err != nil {
					return err
				}
				if err := writePrivateFile(datasetPath, datasetData, datasetFilePermission); err != nil {
					return fmt.Errorf("error creating dataset file: %v", err)
				}
			}

			as.computation.Datasets = slices.Delete(as.computation.Datasets, i, i+1)
			matched = true
			break
		}
	}

	if !matched {
		return ErrUndeclaredDataset
	}

	if len(as.computation.Datasets) == 0 {
		defer as.sm.SendEvent(DataReceived)
	}

	return nil
}

func (as *agentService) Result(ctx context.Context) ([]byte, error) {
	as.mu.Lock()
	defer as.mu.Unlock()
	currentState := as.sm.GetState()
	if currentState != ConsumingResults && currentState != Complete && currentState != Failed {
		return []byte{}, ErrResultsNotReady
	}

	index, ok := IndexFromContext(ctx)
	if !ok {
		return []byte{}, ErrUndeclaredConsumer
	}

	if index < 0 || index >= len(as.computation.ResultConsumers) {
		return []byte{}, ErrUndeclaredConsumer
	}

	if !as.resultsConsumed && currentState == ConsumingResults {
		as.resultsConsumed = true
		defer as.sm.SendEvent(ResultsConsumed)
	}

	return as.result, as.runError
}

func (as *agentService) Attestation(ctx context.Context, reportData [vtpm.SEVNonce]byte, nonce [vtpm.Nonce]byte, attType attestation.PlatformType) ([]byte, error) {
	rawQuote, err := as.attestationClient.GetAttestation(ctx, reportData, nonce, attType)
	if err != nil {
		return []byte{}, errors.Wrap(ErrAttestationFailed, err)
	}
	return rawQuote, nil
}

func (as *agentService) AzureAttestationToken(ctx context.Context, nonce [vtpm.Nonce]byte) ([]byte, error) {
	token, err := as.attestationClient.GetAzureToken(ctx, nonce)
	if err != nil {
		return []byte{}, err
	}
	return token, nil
}

func (as *agentService) runComputation(state statemachine.State) {
	as.runComputationForContext(nil, state)
}

//nolint:contextcheck // Execution uses the current computation context, after checking its scheduled lifetime.
func (as *agentService) runComputationForContext(expectedCtx context.Context, state statemachine.State) {
	as.mu.Lock()
	if expectedCtx != nil && (as.ctx != expectedCtx || expectedCtx.Err() != nil) {
		as.mu.Unlock()
		return
	}
	lifecycleCtx := as.ctx
	ctx := lifecycleCtx
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		as.mu.Unlock()
		return
	}
	as.publishEvent(Starting.String())(state)

	currentDir, err := os.Getwd()
	algoFile := filepath.Join(currentDir, "algo")
	// finish is called with mu held. A response from an earlier lifecycle
	// must never delete or publish files belonging to a later computation.
	finish := func(runErr error, results []byte) {
		if as.ctx != lifecycleCtx || ctx.Err() != nil {
			return
		}
		for _, dir := range []string{algorithm.ResultsDir, algorithm.DatasetsDir} {
			if err := os.RemoveAll(dir); err != nil {
				as.logger.Warn("error removing computation directory", "error", err)
			}
		}
		if err := os.Remove(algoFile); err != nil && !os.IsNotExist(err) {
			as.logger.Warn("error removing algorithm file", "error", err)
		}
		as.runError = runErr
		if runErr != nil {
			// Keep the detailed error for Result consumers only.
			as.logger.Warn("failed to run computation")
			as.publishEvent(Failed.String())(state)
			as.sm.SendEvent(RunFailed)
			return
		}
		as.result = results
		as.publishEvent(Completed.String())(state)
		as.sm.SendEvent(RunComplete)
	}
	if err != nil {
		finish(fmt.Errorf("error getting current directory: %w", err), nil)
		as.mu.Unlock()
		return
	}
	if err := os.Mkdir(algorithm.ResultsDir, 0o755); err != nil {
		finish(fmt.Errorf("error creating results directory: %w", err), nil)
		as.mu.Unlock()
		return
	}
	algoBytes, err := internal.ReadFileBounded(ctx, algoFile, 512<<20)
	if err != nil {
		finish(fmt.Errorf("failed to read algo file: %w", err), nil)
		as.mu.Unlock()
		return
	}
	request := &runnerpb.RunRequest{
		ComputationId: as.computation.ID,
		AlgoType:      as.algoType,
		Algorithm:     algoBytes,
		Requirements:  append([]byte(nil), as.algoRequirements...),
		Args:          append([]string(nil), as.algoArgs...),
		// Datasets implicit on shared FS.
	}
	as.publishEvent(InProgress.String())(state)
	as.mu.Unlock()

	resp, err := as.runnerClient.Run(ctx, request)
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.ctx != lifecycleCtx {
		return
	}
	if ctx.Err() != nil {
		finish(ctx.Err(), nil)
		return
	}
	if err != nil {
		finish(err, nil)
		return
	}
	if resp == nil {
		finish(fmt.Errorf("runner returned no response"), nil)
		return
	}
	if resp.Error != "" {
		finish(errors.New(resp.Error), nil)
		return
	}
	results, _, err := internal.DigestContext(ctx, algorithm.ResultsDir)
	if err != nil {
		finish(fmt.Errorf("failed to zip results: %w", err), nil)
		return
	}
	finish(nil, results)
}

func (as *agentService) publishEvent(status string) statemachine.Action {
	return func(state statemachine.State) {
		as.eventSvc.SendEvent(as.computation.ID, state.String(), status, json.RawMessage{})
	}
}

func (as *agentService) IMAMeasurements(ctx context.Context) ([]byte, []byte, error) {
	data, err := os.ReadFile(ImaMeasurementsFilePath)
	if err != nil {
		return nil, nil, fmt.Errorf("error reading Linux IMA measurements file: %s", err.Error())
	}

	pcr10, err := vtpm.GetPCRSHA1Value(ImaPcrIndex)
	if err != nil {
		return nil, nil, fmt.Errorf("error reading TPM PCR #10: %s", err.Error())
	}

	return data, pcr10, nil
}
