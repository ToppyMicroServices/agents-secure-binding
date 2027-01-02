// Copyright (c) 2026 ToppyMicroServices OÜ
// SPDX-License-Identifier: Apache-2.0

// This test-only process implements the small llama-server HTTP surface needed
// by the managed GGUF integration test. It does not perform model inference.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
)

type fixtureModel struct {
	Output    string `json:"output"`
	TracePath string `json:"trace_path"`
}

type chatRequest struct {
	Model    string `json:"model"`
	Messages []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"messages"`
}

type traceRecord struct {
	Method        string      `json:"method"`
	Path          string      `json:"path"`
	ContentType   string      `json:"content_type"`
	Authorization string      `json:"authorization"`
	Request       chatRequest `json:"request"`
	AdapterSHA256 string      `json:"adapter_sha256,omitempty"`
}

func main() {
	if os.Getenv("ASB_TEST_ENV_POISON") != "" || os.Getenv("LLAMA_ARG_MODEL") != "" {
		log.Fatal("inherited parent environment")
	}
	modelPath := flag.String("model", "", "test fixture model path")
	adapterPath := flag.String("lora", "", "test fixture adapter path")
	alias := flag.String("alias", "", "model alias")
	socketPath := flag.String("host", "", "private Unix socket path")
	noWebUI := flag.Bool("no-webui", false, "disable web UI")
	parallel := flag.Int("parallel", -1, "slot count")
	slots := flag.Bool("slots", false, "slot status")
	savePath := flag.String("slot-save-path", "", "private slot directory")
	ram := flag.Int("cache-ram", -1, "RAM cache")
	checkpoints := flag.Int("ctx-checkpoints", -1, "context checkpoints")
	flag.Parse()
	if flag.NArg() != 0 || *alias != "asb-verified-model" || !*noWebUI ||
		!filepath.IsAbs(*modelPath) || !filepath.IsAbs(*socketPath) {
		log.Fatal("unexpected managed server arguments")
	}
	info, err := os.Stat(*savePath)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 ||
		*savePath != filepath.Join(filepath.Dir(*socketPath), "slots") ||
		*parallel != 1 || !*slots || *ram != 0 || *checkpoints != 0 {
		log.Fatal("expected exclusive managed slot")
	}
	raw, err := os.ReadFile(*modelPath)
	if err != nil || !bytes.HasPrefix(raw, []byte("GGUF")) {
		log.Fatal("invalid test fixture model")
	}
	var model fixtureModel
	if err := json.Unmarshal(raw[4:], &model); err != nil || model.Output == "" || model.TracePath == "" {
		log.Fatal("invalid test fixture model data")
	}
	adapterDigest := ""
	if *adapterPath != "" {
		if !filepath.IsAbs(*adapterPath) {
			log.Fatal("invalid adapter path")
		}
		adapter, err := os.ReadFile(*adapterPath)
		if err != nil || !bytes.HasPrefix(adapter, []byte("GGUF")) {
			log.Fatal("invalid test fixture adapter")
		}
		adapterDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(adapter))
	}
	listener, err := net.Listen("unix", *socketPath)
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	var mu sync.Mutex
	var used bool
	var tokens int
	mux.HandleFunc("GET /slots", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !used {
			_, _ = fmt.Fprint(w, `[{"id":0,"is_processing":false}]`)
			return
		}
		if tokens == 0 {
			// Only a readback after a nonempty erase can produce this marker.
			if err := os.WriteFile(model.TracePath+".erased", []byte("empty"), 0o600); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
		_, _ = fmt.Fprintf(w, `[{"id":0,"is_processing":false,"n_prompt_tokens":%d}]`, tokens)
	})
	mux.HandleFunc("POST /slots/0", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.RawQuery != "action=erase" || r.ContentLength != 0 || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id_slot":0,"n_erased":%d}`, tokens)
		tokens = 0
	})
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024))
		decoder.DisallowUnknownFields()
		var request chatRequest
		if err := decoder.Decode(&request); err != nil {
			http.Error(w, "invalid chat request", http.StatusBadRequest)
			return
		}
		trace := traceRecord{
			Method: r.Method, Path: r.URL.Path,
			ContentType: r.Header.Get("Content-Type"), Authorization: r.Header.Get("Authorization"),
			Request:       request,
			AdapterSHA256: adapterDigest,
		}
		file, err := os.OpenFile(model.TracePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			http.Error(w, "trace unavailable", http.StatusInternalServerError)
			return
		}
		if err := json.NewEncoder(file).Encode(trace); err != nil {
			_ = file.Close()
			http.Error(w, "trace unavailable", http.StatusInternalServerError)
			return
		}
		if err := file.Close(); err != nil {
			http.Error(w, "trace unavailable", http.StatusInternalServerError)
			return
		}
		mu.Lock()
		used, tokens = true, 17
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"model":"untrusted-provider-label","timings":{"predicted_n":1},"choices":[{"index":0,"message":{"role":"assistant","content":%q}}]}`, model.Output)
	})
	if err := http.Serve(listener, mux); err != nil {
		log.Fatal(err)
	}
}
