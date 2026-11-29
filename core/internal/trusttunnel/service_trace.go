package trusttunnel

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"time"
)

func startServiceStage(ctx context.Context) time.Time {
	if ctx.Value(serviceDialKey{}) != nil {
		return time.Now()
	}
	return time.Time{}
}

func logServiceStage(start time.Time, stage string, err error) {
	if start.IsZero() {
		return
	}
	var status StatusError
	outcome := "failed"
	switch {
	case err == nil:
		outcome = "ok"
	case errors.Is(err, context.DeadlineExceeded):
		outcome = "timeout"
	case errors.Is(err, context.Canceled):
		outcome = "canceled"
	case errors.Is(err, ErrAuth), errors.As(err, &status):
		outcome = "rejected"
	}
	// The daemon event log retains messages, not slog attributes.
	slog.Info("TrustTunnel service probe stage=" + stage + " outcome=" + outcome + " duration_ms=" + strconv.FormatInt(time.Since(start).Milliseconds(), 10))
}
