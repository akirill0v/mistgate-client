//go:build darwin || windows

package diag

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/mistgate/mistgate-client/core/internal/profile"
	ttclient "github.com/mistgate/mistgate-client/core/internal/trusttunnel"
)

func attemptTT(ctx context.Context, p *profile.TrustTunnel, endpoint netip.AddrPort, physical interfaceInfo) (time.Duration, error) {
	if p == nil || !endpoint.IsValid() || ctx.Err() != nil {
		return 0, errNoAnswer
	}
	started := time.Now()
	client, err := ttclient.Dial(ctx, ttclient.Config{
		Host: p.Host, Addresses: []string{endpoint.String()}, SNI: p.SNI, Username: p.Username, Password: p.Password,
		HasIPv6: p.HasIPv6, Insecure: p.Insecure, PinSHA256: p.PinSHA256, HasPin: p.HasPin, Certs: p.Certs, Name: p.Name,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialBound(ctx, network, address, physical)
		},
	})
	if err != nil {
		switch {
		case errors.Is(err, ttclient.ErrAuth):
			return 0, errAuthRejected
		case errors.Is(err, ttclient.ErrCertificate), errors.Is(err, ttclient.ErrConfig):
			return 0, errBadConfig
		default:
			return 0, errNoAnswer
		}
	}
	defer client.Close()
	if err := client.Check(ctx); err != nil {
		switch {
		case ttclient.IsRefusal(err):
			return 0, errAuthRejected
		case errors.Is(err, ttclient.ErrCertificate), errors.Is(err, ttclient.ErrConfig):
			return 0, errBadConfig
		default:
			return 0, errNoAnswer
		}
	}
	return max(time.Since(started), time.Microsecond), nil
}
