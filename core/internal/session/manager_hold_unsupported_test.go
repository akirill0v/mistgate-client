package session

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mistgate/mistgate-client/core/internal/engine"
)

type noHoldEngine struct {
	*engine.Fake
	blockFirst bool
	attempts   chan engine.Target
	starts     atomic.Int32
}

func (*noHoldEngine) SupportsHold() bool { return false }

func (e *noHoldEngine) Start(ctx context.Context, target engine.Target, report func(engine.Step)) (engine.Info, error) {
	attempt := e.starts.Add(1)
	e.attempts <- target
	if e.blockFirst && attempt == 1 {
		<-ctx.Done()
		return engine.Info{}, ctx.Err()
	}
	if target.Hold {
		return engine.Info{}, &engine.Failure{Code: "kill_switch_unsupported", Err: errors.New("hold unsupported")}
	}
	return e.Fake.Start(ctx, target, report)
}

func TestAdapterChangeOnEngineWithoutHold(t *testing.T) {
	for _, state := range []string{"connecting", "connected", "protected"} {
		t.Run(state, func(t *testing.T) {
			mode := "off"
			if state == "protected" {
				mode = "while"
			}
			store := testSettings(t, mode)
			fake := &noHoldEngine{Fake: engine.NewFake(engine.FakeConfig{}), blockFirst: state == "connecting", attempts: make(chan engine.Target, 8)}
			m := NewManager(fake, store.Get)
			defer m.Close()
			events, err := m.Events().Subscribe([]string{"status"})
			if err != nil {
				t.Fatal(err)
			}
			defer events.Close()
			if _, err := m.Connect(context.Background(), engine.Target{Server: "a"}); err != nil {
				t.Fatal(err)
			}
			next := func() engine.Target {
				t.Helper()
				select {
				case target := <-fake.attempts:
					return target
				case <-time.After(time.Second):
					t.Fatal("no attempt")
					return engine.Target{}
				}
			}
			next()
			if state != "connecting" {
				waitForStatus(t, events.C, func(s Status) bool { return s.State == "connected" })
			}
			if _, err := store.Set(map[string]json.RawMessage{"mtu": json.RawMessage("1400")}); err != nil {
				t.Fatal(err)
			}
			m.SettingsChanged()
			if target := next(); target.Hold != (state == "protected") {
				t.Fatalf("replacement Hold = %t", target.Hold)
			}
			if state == "protected" {
				waitForStatus(t, events.C, func(s Status) bool { return s.State == "error" && s.Error == "kill_switch_unsupported" })
				return
			}
			waitForStatus(t, events.C, func(s Status) bool { return s.State == "connected" })
			if fake.HoldCount() != 0 || fake.StopCount() == 0 {
				t.Fatalf("holds=%d, stops=%d", fake.HoldCount(), fake.StopCount())
			}
		})
	}
}
