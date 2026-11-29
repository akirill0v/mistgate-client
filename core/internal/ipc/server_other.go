//go:build !windows && !darwin

package ipc

import (
	"context"
	"errors"
)

// ponytail: compile-only placeholder; the real port is a unix socket with peer-credential checks.
func runPipeServer(ctx context.Context, server *Server) error {
	return errors.New("ipc: no transport on this OS yet")
}
