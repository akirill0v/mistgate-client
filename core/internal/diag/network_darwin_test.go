package diag

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	"github.com/mistgate/mistgate-client/core/internal/profile"
)

func TestDarwinLatencyAndDiagnostics(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	address := listener.Addr().(*net.TCPAddr)
	profiles := []profile.Profile{
		{Sub: "local", Protocol: "vless", VLESS: &profile.VLESS{Host: "localhost", Port: uint16(address.Port)}},
		{Sub: "local", Protocol: "trusttunnel", TT: &profile.TrustTunnel{Addresses: []string{address.String()}}},
	}
	original := physicalNetwork
	defer func() { physicalNetwork = original }()
	blocked := errors.New("test disallows this address")
	physicalNetwork = func() (interfaceInfo, error) {
		return interfaceInfo{Index: 1, Kind: "other", control: func(network, endpoint string, _ syscall.RawConn) error {
			if network == "tcp4" && endpoint == address.String() {
				return nil
			}
			return blocked
		}}, nil
	}
	ctx := context.Background()
	for _, p := range profiles {
		if rtt, err := Latency(ctx, p, time.Second); err != nil || rtt <= 0 {
			t.Fatalf("%s latency = %v, %v", p.Protocol, rtt, err)
		}
	}
	runner := NewRunner(Config{Profiles: func() ([]profile.Profile, error) { return profiles[:1], nil },
		STUNServers: []string{}, DNSNames: []string{}, DoHResolvers: []string{}, ForeignHosts: []string{},
	}, nil)
	result, err := runner.check(ctx, "local")
	if err != nil {
		t.Fatal(err)
	}
	for _, server := range result.Servers {
		if server.Verdict != "app" || server.Reason != "engine_error" {
			t.Fatalf("unsupported %s handshake misreported: %+v", server.Protocol, server)
		}
	}
	if _, err := dialBound(ctx, "tcp4", address.String(), interfaceInfo{}); err == nil {
		t.Fatal("unscoped dial succeeded")
	}
	physicalNetwork = func() (interfaceInfo, error) { return interfaceInfo{}, errors.New("offline") }
	if _, err := runner.check(ctx, "local"); err == nil || err.Error() != "offline" {
		t.Fatalf("diagnostics with no uplink: %v", err)
	}
	if _, err := Latency(ctx, profiles[0], time.Second); err == nil || err.Error() != "offline" {
		t.Fatalf("latency with no uplink: %v", err)
	}
}

func TestDarwinTrustTunnelDiagnosticChecksCredentials(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "_check" || r.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" {
			t.Errorf("unexpected check: %s %s", r.Method, r.Host)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	endpoint := server.Listener.Addr().String()
	physical := interfaceInfo{Index: 1, control: func(network, address string, _ syscall.RawConn) error {
		if network != "tcp4" || address != endpoint {
			return errors.New("test disallows this address")
		}
		return nil
	}}
	p := profile.Profile{Protocol: "trusttunnel", TT: &profile.TrustTunnel{
		Host: "example.test", Addresses: []string{endpoint}, Username: "user", Password: "pass", Insecure: true,
	}}
	config := NewRunner(Config{}, nil).config
	result, _ := checkProfile(context.Background(), p, physical, config)
	if result.Verdict != "ok" || result.Reason != "" {
		t.Fatalf("TrustTunnel diagnostic: %+v", result)
	}
}
