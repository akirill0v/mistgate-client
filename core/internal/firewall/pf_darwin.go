package firewall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	pfLeaf = "com.mistgate.killswitch"
	pfRoot = "anchor \"" + pfLeaf + "\" all"
	pfHold = "block drop all\npass on lo0 all no state\n"
)

// PFProtocol identifies the transport protocol of a physical tunnel peer.
type PFProtocol string

const (
	PFTCP PFProtocol = "tcp"
	PFUDP PFProtocol = "udp"
)

// PFPeer allows only the nominated remote address and port on a specific en interface.
// This exception applies to packets, not to an application or a socket.
type PFPeer struct {
	Interface string
	Protocol  PFProtocol
	Endpoint  netip.AddrPort
}

// ponytail: one dedicated leaf, one writer per host. The caller must ensure
// exclusive administrative ownership; pfctl cannot atomically check root/skip
// settings and replace the leaf. Stock macOS PF configuration is unsupported.
var darwinPF = ownedPF{run: runPFCTL}

// HoldPF blocks IPv4 and IPv6 except loopback. PF must already be enabled and
// its entire root filter must be the unconditional com.mistgate.killswitch
// anchor, with no states, translations or skipped interfaces. See pf_darwin.md.
func HoldPF() error { return darwinPF.hold() }

// ConnectPF replaces a verified hold with loopback, the nominated utun and
// exact stateless peer exceptions. Call HoldPF first, including for a retry.
func ConnectPF(utun string, peers []PFPeer) error { return darwinPF.connect(utun, peers) }

// ReleasePF deliberately removes only this process's verified restrictive leaf.
func ReleasePF() error { return darwinPF.release() }

type ownedPF struct {
	mu      sync.Mutex
	run     func(input string, args ...string) (string, error)
	current string // exact rules last verified on this instance, or empty
}

var (
	pfInterface = regexp.MustCompile(`^[a-zA-Z0-9_]{1,15}$`)
	pfUtun      = regexp.MustCompile(`^utun[0-9]{1,11}$`)
	pfPhysical  = regexp.MustCompile(`^en[0-9]{1,13}$`)
	pfEnabled   = regexp.MustCompile(`^Status: Enabled for [0-9]+ days [0-9]{2}:[0-9]{2}:[0-9]{2}([[:blank:]].*)?$`)
)

func (p *ownedPF) hold() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.replace(pfHold, nil)
}

func (p *ownedPF) connect(utun string, peers []PFPeer) error {
	if !pfUtun.MatchString(utun) {
		return errors.New("PF: expected a numeric utun interface")
	}
	var rules strings.Builder
	rules.WriteString(pfHold)
	fmt.Fprintf(&rules, "pass on %s all no state\n", utun)
	interfaces := []string{utun}
	for i, peer := range peers {
		addr := peer.Endpoint.Addr()
		if !pfPhysical.MatchString(peer.Interface) || (peer.Protocol != PFTCP && peer.Protocol != PFUDP) ||
			!addr.IsGlobalUnicast() || addr.Is4In6() || addr.Zone() != "" || peer.Endpoint.Port() == 0 {
			return fmt.Errorf("PF: invalid physical peer %d", i)
		}
		interfaces = append(interfaces, peer.Interface)
		family := "inet"
		if addr.Is6() {
			family = "inet6"
		}
		fmt.Fprintf(&rules, "pass out on %s %s proto %s from any to %s port = %d no state\n", peer.Interface, family, peer.Protocol, addr, peer.Endpoint.Port())
		fmt.Fprintf(&rules, "pass in on %s %s proto %s from %s port = %d to any no state\n", peer.Interface, family, peer.Protocol, addr, peer.Endpoint.Port())
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current != pfHold {
		return errors.New("PF: connect requires a verified hold")
	}
	return p.replace(rules.String(), interfaces)
}

func (p *ownedPF) release() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.replace("", nil)
}

func (p *ownedPF) checkLive(interfaces []string) error {
	status, err := p.run("", "-s", "info")
	if err != nil {
		return err
	}
	first, _, _ := strings.Cut(strings.TrimSpace(status), "\n")
	if !pfEnabled.MatchString(first) {
		return errors.New("PF: not enabled or unknown status format")
	}
	checks := []struct {
		want, reason string
		args         []string
	}{
		{pfRoot, "root filter must contain only the unconditional owned hook", []string{"-s", "rules"}},
		{"", "root translations are unsupported", []string{"-s", "nat"}},
		{"", "preexisting states can bypass filtering", []string{"-s", "states"}},
		{"", "owned leaf has nested anchors", []string{"-a", pfLeaf, "-s", "Anchors"}},
		{"", "owned leaf has tables", []string{"-a", pfLeaf, "-s", "Tables"}},
	}
	for _, check := range checks {
		got, err := p.run("", check.args...)
		if err != nil {
			return err
		}
		if strings.TrimSpace(got) != check.want {
			return fmt.Errorf("PF: %s", check.reason)
		}
	}
	output, err := p.run("", "-v", "-s", "Interfaces")
	if err != nil {
		return err
	}
	seen := make(map[string]bool)
	for _, name := range strings.Split(strings.TrimSpace(output), "\n") {
		// pfctl marks skipped entries with ' (skip)'. Reject any annotation, not
		// just recognized ones; a skip on any interface can bypass the root hook.
		name = strings.TrimSpace(name)
		if !pfInterface.MatchString(name) {
			return errors.New("PF: skipped interface or unknown interface format")
		}
		seen[name] = true
	}
	for _, name := range append([]string{"lo0"}, interfaces...) {
		if !seen[name] {
			return fmt.Errorf("PF: interface %s not reported by PF", name)
		}
	}
	return nil
}

func (p *ownedPF) readLeaf() (string, error) {
	got, err := p.run("", "-a", pfLeaf, "-s", "rules")
	return strings.TrimSpace(got), err
}

// replace runs under mu. If a permissive change cannot be verified, only the
// fixed hold can be restored, and only after owning a verified restrictive leaf.
func (p *ownedPF) replace(rules string, interfaces []string) error {
	if err := p.checkLive(interfaces); err != nil {
		return fmt.Errorf("PF protection unverified: %w", err)
	}
	before, err := p.readLeaf()
	if err != nil {
		return fmt.Errorf("PF protection unverified: %w", err)
	}
	want := strings.TrimSpace(rules)
	hold := strings.TrimSpace(pfHold)
	if before != strings.TrimSpace(p.current) {
		return errors.New("PF protection unverified: unexpected content in owned leaf; refusing to replace it")
	}
	if before == want {
		p.current = rules
		return nil
	}
	// pfctl(8): -a scopes the load, -R loads only filter rules, -n only parses;
	// -o none avoids optimizations that need tables or may change rule ordering.
	parsed, err := p.run(rules, "-a", pfLeaf, "-n", "-v", "-o", "none", "-R", "-f", "-")
	if err != nil {
		return fmt.Errorf("parse PF leaf: %w", err)
	}
	if strings.TrimSpace(parsed) != want {
		return errors.New("PF: parser did not reproduce the intended leaf")
	}
	_, loadErr := p.run(rules, "-a", pfLeaf, "-o", "none", "-R", "-f", "-")
	liveErr := p.checkLive(interfaces)
	got, readErr := p.readLeaf()
	if loadErr == nil && liveErr == nil && readErr == nil && got == want {
		p.current = rules
		return nil
	}
	readOK := readErr == nil
	if readOK && got != want {
		readErr = errors.New("unexpected PF leaf readback")
	}
	updateErr := fmt.Errorf("update PF leaf: %w", errors.Join(loadErr, liveErr, readErr))
	if liveErr == nil && readOK && got == before && before != "" {
		return updateErr
	}
	if p.current != "" {
		// No rollback over a reported foreign leaf. An unreadable leaf after our
		// own transaction is safe to overwrite only under exclusive ownership.
		if err := p.checkLive(nil); err != nil {
			return fmt.Errorf("PF protection unknown: %w", errors.Join(updateErr, err))
		}
		if readOK && got != want && got != before {
			return fmt.Errorf("PF protection unknown: %w", updateErr)
		}
		_, restoreErr := p.run(pfHold, "-a", pfLeaf, "-o", "none", "-R", "-f", "-")
		liveErr = p.checkLive(nil)
		restored, err := p.readLeaf()
		if err == nil && restored != hold {
			err = errors.New("unexpected PF hold readback")
		}
		if rollbackErr := errors.Join(restoreErr, liveErr, err); rollbackErr != nil {
			return fmt.Errorf("PF protection unknown: %w", errors.Join(updateErr, fmt.Errorf("restore PF hold: %w", rollbackErr)))
		}
		p.current = pfHold
		return fmt.Errorf("verified PF hold restored: %w", updateErr)
	}
	return fmt.Errorf("PF protection unknown: %w", updateErr)
}

func runPFCTL(input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/sbin/pfctl", args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	diagnostic := stderr.String()
	// Apple emits these fixed notices even on successful non-global commands.
	const loadNotice = "pfctl: Use of -f option, could result in flushing of rules\npresent in the main ruleset added by the system at startup.\nSee /etc/pf.conf for further details.\n"
	diagnostic = strings.ReplaceAll(diagnostic, "No ALTQ support in kernel\nALTQ related functions disabled\n", "")
	if len(args) >= 2 && args[len(args)-2] == "-f" {
		diagnostic = strings.ReplaceAll(diagnostic, loadNotice, "")
	}
	if diagnostic = strings.TrimSpace(diagnostic); diagnostic != "" {
		err = errors.Join(err, errors.New(diagnostic))
	}
	if err != nil {
		return "", fmt.Errorf("pfctl %s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}
