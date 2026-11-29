//go:build windows || darwin

package engine

import (
	"context"
	"errors"
	ttclient "github.com/mistgate/mistgate-client/core/internal/trusttunnel"
	"strconv"
)

// verifyReason words why the tunnel check failed, for the log: a class of failure, never an address or a name.
func verifyReason(err error) string {
	var status interface{ StatusCode() int }
	var tt ttclient.StatusError
	switch {
	case errors.As(err, &tt) && tt.Warning != 0:
		return "the server answered " + strconv.Itoa(tt.Code) + ", warning " + strconv.Itoa(tt.Warning)
	case errors.As(err, &status):
		return "the server answered " + strconv.Itoa(status.StatusCode())
	case errors.Is(err, context.DeadlineExceeded):
		return "no answer in time"
	case errors.Is(err, errTTUnavailable):
		return "the session is gone"
	default:
		return "the connection was closed"
	}
}

func step(report func(Step), current Step) {
	if report != nil {
		report(current)
	}
}

func failure(code, message string) error {
	return &Failure{Code: code, Err: errors.New(message)}
}
