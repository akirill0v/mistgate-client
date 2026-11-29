package firewall

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

const testHold = "block drop all\npass on lo0 all no state\n"

type fakePF struct {
	t                                                           *testing.T
	root, info, interfaces, states, nat, children, tables, leaf string
	loads                                                       []string
	failedLoad, badReadback                                     int
	unreadable                                                  bool
}

func newFakePF(t *testing.T) *fakePF {
	return &fakePF{t: t, root: "anchor \"com.mistgate.killswitch\" all\n", info: "Status: Enabled for 0 days 00:00:01 Debug: Urgent\n", interfaces: "all\nen0\nlo0\nutun9\n"}
}

func (f *fakePF) run(input string, args ...string) (string, error) {
	switch strings.Join(args, " ") {
	case "-s info":
		return f.info, nil
	case "-s rules":
		return f.root, nil
	case "-s nat":
		return f.nat, nil
	case "-s states":
		return f.states, nil
	case "-v -s Interfaces":
		return f.interfaces, nil
	case "-a com.mistgate.killswitch -s Anchors":
		return f.children, nil
	case "-a com.mistgate.killswitch -s Tables":
		return f.tables, nil
	case "-a com.mistgate.killswitch -s rules":
		if f.unreadable {
			return "", errors.New("unreadable")
		}
		return f.leaf, nil
	case "-a com.mistgate.killswitch -n -v -o none -R -f -":
		return input, nil
	case "-a com.mistgate.killswitch -o none -R -f -":
		f.loads = append(f.loads, input)
		if len(f.loads) == f.failedLoad {
			return "", errors.New("load failed")
		}
		f.leaf = input
		if len(f.loads) == f.badReadback {
			f.unreadable = true
		}
		return "", nil
	default:
		f.t.Fatalf("unexpected PF invocation: %q", args)
		return "", nil
	}
}

func TestDarwinPFRejectsInvalidPeersBeforeLoad(t *testing.T) {
	for _, peer := range []PFPeer{
		{Interface: "en0\npass all", Protocol: PFUDP, Endpoint: netip.MustParseAddrPort("192.0.2.1:443")},
		{Interface: "en0", Protocol: PFProtocol("tcp quick"), Endpoint: netip.MustParseAddrPort("192.0.2.1:443")},
		{Interface: "en0", Protocol: PFUDP, Endpoint: netip.MustParseAddrPort("[fe80::1%en0]:443")},
		{Interface: "en0", Protocol: PFUDP, Endpoint: netip.MustParseAddrPort("[::ffff:192.0.2.1]:443")},
		{Interface: "en0", Protocol: PFUDP, Endpoint: netip.MustParseAddrPort("192.0.2.1:0")},
		{Interface: "en1", Protocol: PFUDP, Endpoint: netip.MustParseAddrPort("192.0.2.1:443")},
	} {
		f := newFakePF(t)
		pf := ownedPF{run: f.run}
		if err := pf.hold(); err != nil {
			t.Fatal(err)
		}
		if err := pf.connect("utun9", []PFPeer{peer}); err == nil || len(f.loads) != 1 || f.leaf != testHold {
			t.Fatalf("peer=%v err=%v loads=%q", peer, err, f.loads)
		}
	}
}

func TestDarwinPFReleaseFailureRestoresHold(t *testing.T) {
	f := newFakePF(t)
	pf := ownedPF{run: func(input string, args ...string) (string, error) {
		if f.unreadable && input == testHold && strings.Join(args, " ") == "-a com.mistgate.killswitch -o none -R -f -" {
			f.unreadable = false
		}
		return f.run(input, args...)
	}}
	if err := pf.hold(); err != nil {
		t.Fatal(err)
	}
	if err := pf.connect("utun9", nil); err != nil {
		t.Fatal(err)
	}
	f.badReadback = 3
	if err := pf.release(); err == nil || f.leaf != testHold || pf.current != testHold {
		t.Fatalf("err=%v leaf=%q current=%q", err, f.leaf, pf.current)
	}
}

func TestDarwinPFOwnedLeaf(t *testing.T) {
	f := newFakePF(t)
	pf := ownedPF{run: f.run}
	if err := pf.hold(); err != nil {
		t.Fatal(err)
	}
	if f.leaf != testHold {
		t.Fatalf("hold rules: %q", f.leaf)
	}
	if err := pf.connect("utun9", []PFPeer{
		{Interface: "en0", Protocol: PFTCP, Endpoint: netip.MustParseAddrPort("192.0.2.42:8443")},
		{Interface: "en0", Protocol: PFUDP, Endpoint: netip.MustParseAddrPort("[2001:db8::42]:51820")},
	}); err != nil {
		t.Fatal(err)
	}
	const want = testHold + "pass on utun9 all no state\n" +
		"pass out on en0 inet proto tcp from any to 192.0.2.42 port = 8443 no state\n" +
		"pass in on en0 inet proto tcp from 192.0.2.42 port = 8443 to any no state\n" +
		"pass out on en0 inet6 proto udp from any to 2001:db8::42 port = 51820 no state\n" +
		"pass in on en0 inet6 proto udp from 2001:db8::42 port = 51820 to any no state\n"
	if f.leaf != want {
		t.Fatalf("connected rules: %q", f.leaf)
	}
	if err := pf.release(); err != nil {
		t.Fatal(err)
	}
	if len(f.loads) != 3 || f.leaf != "" {
		t.Fatalf("release: %q", f.loads)
	}
}

func TestDarwinPFRejectsUnsupportedLiveProfile(t *testing.T) {
	for name, edit := range map[string]func(*fakePF){
		"disabled":            func(f *fakePF) { f.info = "Status: Disabled" },
		"unknown status":      func(f *fakePF) { f.info = "" },
		"missing hook":        func(f *fakePF) { f.root = "anchor \"other\" all" },
		"preceding quick":     func(f *fakePF) { f.root = "pass quick all\n" + f.root },
		"later unknown":       func(f *fakePF) { f.root += "anchor \"com.apple/*\" all\n" },
		"skip":                func(f *fakePF) { f.interfaces += "bridge0 (skip)\n" },
		"unknown interfaces":  func(f *fakePF) { f.interfaces += "???\n" },
		"existing state":      func(f *fakePF) { f.states = "tcp state" },
		"translation":         func(f *fakePF) { f.nat = "nat-anchor \"other/*\" all" },
		"nested anchor":       func(f *fakePF) { f.children = "com.mistgate.killswitch/nested" },
		"existing table":      func(f *fakePF) { f.tables = "existing" },
		"unknown leaf policy": func(f *fakePF) { f.leaf = "pass quick all" },
		"preexisting hold":    func(f *fakePF) { f.leaf = testHold },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakePF(t)
			edit(f)
			pf := ownedPF{run: f.run}
			if err := pf.hold(); err == nil || len(f.loads) != 0 {
				t.Fatalf("err=%v loads=%q", err, f.loads)
			}
		})
	}
}

func TestDarwinPFFailurePreservesHold(t *testing.T) {
	for _, tc := range []struct {
		name             string
		badRead, badLoad int
		unknown          bool
	}{
		{name: "rejected connect", badLoad: 2},
		{name: "unreadable connect", badRead: 2},
		{name: "rollback failed", badRead: 2, badLoad: 3, unknown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakePF(t)
			pf := ownedPF{run: func(input string, args ...string) (string, error) {
				if f.unreadable && input == testHold && strings.Join(args, " ") == "-a com.mistgate.killswitch -o none -R -f -" {
					f.unreadable = false
				}
				return f.run(input, args...)
			}}
			if err := pf.hold(); err != nil {
				t.Fatal(err)
			}
			f.badReadback, f.failedLoad = tc.badRead, tc.badLoad
			err := pf.connect("utun9", nil)
			if err == nil || strings.Contains(err.Error(), "protection unknown") != tc.unknown {
				t.Fatalf("error: %v", err)
			}
			if !tc.unknown && f.leaf != testHold {
				t.Fatalf("hold not preserved: %q", f.leaf)
			}
		})
	}
}
