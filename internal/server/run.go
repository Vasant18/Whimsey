package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

// Endpoint is one listener and what it serves.
type Endpoint struct {
	Listener net.Listener
	Handler  http.Handler
}

// Run serves every endpoint until ctx ends or one of them fails, then waits up
// to drain for the requests under way.
func Run(ctx context.Context, logLine func(string), drain time.Duration, endpoints ...Endpoint) error {
	if logLine == nil {
		logLine = func(string) {}
	}
	servers := make([]*http.Server, len(endpoints))
	failed := make(chan error, len(endpoints))
	for i, e := range endpoints {
		servers[i] = HTTP(e.Handler, logLine)
		go func() { failed <- servers[i].Serve(e.Listener) }()
	}
	var result error
	select {
	case <-ctx.Done():
	case result = <-failed:
	}
	logLine("stopping")
	wait, cancel := context.WithTimeout(context.Background(), drain)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(wait); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logLine("a request was still under way at the stop")
			s.Close()
		}
	}
	return result
}
