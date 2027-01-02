// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

package cocos_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent"
	"github.com/ToppyMicroServices/agents-secure-binding/v2/agent/auth"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

func identity(t *testing.T) ([]byte, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return der, priv
}

func request(ctx context.Context, id string, key ed25519.PrivateKey, role auth.UserRole, method string) context.Context {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	nonce := rand.Text()
	payload := auth.SignaturePayload(instance, id, role, method, now, nonce)
	return metadata.AppendToOutgoingContext(ctx,
		auth.SignatureMetadataKey, base64.StdEncoding.EncodeToString(ed25519.Sign(key, payload)),
		auth.SignatureTimestampMetadataKey, now, auth.SignatureNonceMetadataKey, nonce)
}

func readResult(ctx context.Context, client agent.AgentServiceClient, id string, key ed25519.PrivateKey) ([]byte, error) {
	stream, err := client.Result(request(ctx, id, key, auth.ConsumerRole, agent.AgentService_Result_FullMethodName), &agent.ResultRequest{})
	if err != nil {
		return nil, err
	}
	var result []byte
	for {
		part, err := stream.Recv()
		if err == io.EOF {
			// Result size belongs to the caller, outside the observer.
			headers, err := stream.Header()
			sizes := headers.Get("file-size")
			if err != nil || len(sizes) != 1 || sizes[0] != fmt.Sprint(len(result)) {
				return nil, fmt.Errorf("private result size missing or changed")
			}
			return result, nil
		}
		if err != nil {
			return result, err
		}
		if len(result)+len(part.File) > 65536 {
			return nil, fmt.Errorf("unexpected result size")
		}
		result = append(result, part.File...)
	}
}
