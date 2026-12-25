package gateman

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestLocalModeOnly(t *testing.T) {
	local := strings.Replace(strings.Replace(serveTestTongmun, "tongmun", "private", 1), serveTongmunHost, servePrivateHost, 1)
	if !localMode([]byte(local)) {
		t.Fatal("private mode")
	}
	for _, raw := range []string{serveTestTongmun, "{}", strings.Replace(local, "private", "remote", 1), strings.Replace(local, servePrivateHost, serveTongmunHost, 1)} {
		if localMode([]byte(raw)) {
			t.Fatal("unexpected web mode")
		}
	}
}

func TestLocalReadOnly(t *testing.T) {
	e := newEntryObserver(nil)
	e.recordForwarded(contractOK)
	e.mu.Lock()
	e.injection.blocked = 7
	e.denials[0], e.denials[1] = 1, 2
	e.failures = 4
	e.mu.Unlock()
	n := 0
	p := &readiness{check: func(context.Context) bool { n++; return true }}
	l := &localGate{observer: e}
	l.state.Store(p)
	if !currentLocal.CompareAndSwap(nil, l) {
		t.Fatal("unavailable")
	}
	defer currentLocal.Store(nil)
	if readGateStatus(t.Context()).Available {
		t.Fatal("missing readiness")
	}
	p.opened.Store(true)
	p.ok(t.Context())
	want := gateStatus{true, true, 1, 7, 3, 4}
	if got := readGateStatus(t.Context()); got != want || n != 1 {
		t.Fatalf("status=%+v checks=%d", got, n)
	}
	p.last.Store(&readinessSample{time.Now().Add(-time.Minute), true})
	if readGateStatus(t.Context()).Available || n != 1 {
		t.Fatal("stale readiness")
	}
}
