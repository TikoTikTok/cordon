// Package api serves the embedded UI and the local JSON API.
//
// The server binds to loopback only. Every /api call must carry the session
// token (defeats cross-site requests from a browser) and a loopback Host
// header (defeats DNS rebinding).
package api

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"cordon/internal/core"
	"cordon/internal/model"
	"cordon/ui"
)

type Server struct {
	m     *core.Manager
	token string
	port  int
	Quit  chan struct{}
}

func New(m *core.Manager, port int) *Server {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return &Server{m: m, token: hex.EncodeToString(b), port: port, Quit: make(chan struct{}, 1)}
}

func (s *Server) hostOK(r *http.Request) bool {
	h, p, err := net.SplitHostPort(r.Host)
	return err == nil && p == fmt.Sprint(s.port) && (h == "127.0.0.1" || h == "localhost")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func done(w http.ResponseWriter, err error) {
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) Handler() http.Handler {
	api := http.NewServeMux()
	api.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.m.State())
	})
	api.HandleFunc("POST /api/networks", func(w http.ResponseWriter, r *http.Request) {
		n, err := s.m.CreateNetwork()
		if err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, n)
	})
	api.HandleFunc("PUT /api/networks/{id}", func(w http.ResponseWriter, r *http.Request) {
		n := &model.Network{}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(n); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		n.ID = r.PathValue("id")
		done(w, s.m.SaveNetwork(n))
	})
	api.HandleFunc("DELETE /api/networks/{id}", func(w http.ResponseWriter, r *http.Request) {
		done(w, s.m.DeleteNetwork(r.PathValue("id")))
	})
	api.HandleFunc("POST /api/networks/{id}/release", func(w http.ResponseWriter, r *http.Request) {
		done(w, s.m.Release(r.PathValue("id")))
	})
	api.HandleFunc("POST /api/networks/{id}/leases/delete", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ MAC string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.m.DeleteLease(r.PathValue("id"), body.MAC)
		done(w, nil)
	})
	// ?adapter=<name> watches any adapter of this PC instead of the network.
	api.HandleFunc("GET /api/networks/{id}/traffic", func(w http.ResponseWriter, r *http.Request) {
		snap, err := s.m.Traffic(r.PathValue("id"), r.URL.Query().Get("adapter"), r.URL.Query().Get("pf"))
		why := ""
		if err != nil {
			why = err.Error()
		}
		writeJSON(w, http.StatusOK, map[string]any{"running": err == nil, "why": why, "traffic": snap})
	})
	api.HandleFunc("POST /api/networks/{id}/capture", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ On bool }
		_ = json.NewDecoder(r.Body).Decode(&body)
		path, err := s.m.Capture(r.PathValue("id"), r.URL.Query().Get("adapter"), body.On)
		if err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"path": path})
	})
	api.HandleFunc("POST /api/networks/{id}/capture/reveal", func(w http.ResponseWriter, r *http.Request) {
		done(w, s.m.RevealCapture(r.PathValue("id"), r.URL.Query().Get("adapter")))
	})
	api.HandleFunc("GET /api/networks/{id}/packets/{pid}", func(w http.ResponseWriter, r *http.Request) {
		pid, _ := strconv.ParseUint(r.PathValue("pid"), 10, 64)
		d, err := s.m.Packet(r.PathValue("id"), r.URL.Query().Get("adapter"), pid)
		if err != nil {
			fail(w, http.StatusNotFound, err)
			return
		}
		writeJSON(w, http.StatusOK, d)
	})
	api.HandleFunc("GET /api/networks/{id}/packets/{pid}/conversation", func(w http.ResponseWriter, r *http.Request) {
		pid, _ := strconv.ParseUint(r.PathValue("pid"), 10, 64)
		c, err := s.m.Conversation(r.PathValue("id"), r.URL.Query().Get("adapter"), pid)
		if err != nil {
			fail(w, http.StatusNotFound, err)
			return
		}
		writeJSON(w, http.StatusOK, c)
	})
	api.HandleFunc("GET /api/tlskeys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.m.KeyLogState())
	})
	api.HandleFunc("POST /api/tlskeys", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ On bool }
		_ = json.NewDecoder(r.Body).Decode(&body)
		if err := s.m.SetKeyLog(body.On); err != nil {
			fail(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, s.m.KeyLogState())
	})
	api.HandleFunc("POST /api/adapters/refresh", func(w http.ResponseWriter, r *http.Request) {
		s.m.RefreshProbe()
		done(w, nil)
	})
	api.HandleFunc("POST /api/switches", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Name string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		done(w, s.m.CreateSwitch(body.Name))
	})
	api.HandleFunc("GET /api/export", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `attachment; filename="cordon-config.json"`)
		writeJSON(w, http.StatusOK, s.m.Export())
	})
	api.HandleFunc("POST /api/import", func(w http.ResponseWriter, r *http.Request) {
		c := &model.Config{}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(c); err != nil {
			fail(w, http.StatusBadRequest, fmt.Errorf("not a Cordon configuration file: %w", err))
			return
		}
		done(w, s.m.Import(c))
	})
	api.HandleFunc("POST /api/quit", func(w http.ResponseWriter, r *http.Request) {
		done(w, nil)
		select {
		case s.Quit <- struct{}{}:
		default:
		}
	})

	static := http.FileServer(http.FS(ui.Files))
	index, _ := ui.Files.ReadFile("index.html")
	index = bytes.Replace(index, []byte("__TOKEN__"), []byte(s.token), 1)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.hostOK(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			tok := r.Header.Get("X-Cordon-Token")
			if subtle.ConstantTimeCompare([]byte(tok), []byte(s.token)) != 1 {
				fail(w, http.StatusUnauthorized, fmt.Errorf("missing or stale session token: reload the page"))
				return
			}
			api.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(index)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		static.ServeHTTP(w, r)
	})
}
