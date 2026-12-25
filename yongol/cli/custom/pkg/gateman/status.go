package gateman

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	tm "github.com/tangine/tangine/go/pkg/tangine"
)

// LocalWeb은 전용 설치 구성만 판별한다. 바스티온과 외부 진입점에는 조회 문을 만들지 않는다.
func LocalWeb(tm.Context, tm.Backing) (float64, any) {
	data, err := os.ReadFile(filepath.Join(serveConfigDir, "entry.json"))
	if err == nil && localMode(data) {
		return 1, nil
	}
	return -1, nil
}

func localMode(data []byte) bool {
	cfg, err := parseServeConfig(data)
	return err == nil && cfg.mode == serveModePrivate
}

type localGate struct {
	cancel   context.CancelFunc
	done     chan error
	state    atomic.Pointer[readiness]
	observer *entryObserver
}

var currentLocal atomic.Pointer[localGate]

// OpenLocal은 진입점 준비가 끝나기 전에도 별도 내부 HTTP 서버가 준비 현황을 표시할 수 있게 한다.
func OpenLocal(c tm.Context, _ tm.Backing) error {
	e, err := loadServe(serveConfigDir, serveTLSDir)
	if err != nil {
		return err
	}
	if !e.private || (os.Getenv("BACKEND_HTTP_PORT") != "" && os.Getenv("BACKEND_HTTP_PORT") != "8080") {
		return errServeConfig
	}
	ctx, cancel := context.WithCancel(tm.GoContext(c))
	local := &localGate{cancel: cancel, done: make(chan error, 1), observer: e.observer}
	if !currentLocal.CompareAndSwap(nil, local) {
		cancel()
		return errServeConfig
	}
	e.local = local
	go func() {
		err := e.serveGuarded(ctx)
		local.done <- err
		if ctx.Err() == nil {
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		}
	}()
	return nil
}

func CloseLocal(tm.Context, tm.Backing) error {
	local := currentLocal.Swap(nil)
	if local == nil {
		return nil
	}
	local.cancel()
	return <-local.done
}

type gateStatus struct {
	Available, Ready                    bool
	Observed, Blocked, Denied, Failures uint64
}

func readGateStatus(_ context.Context) gateStatus {
	l := currentLocal.Load()
	if l == nil || l.observer == nil {
		return gateStatus{}
	}
	p := l.state.Load()
	if p == nil || p.check == nil {
		return gateStatus{}
	}
	last := p.last.Load()
	if last == nil || time.Since(last.checked) > 30*time.Second {
		return gateStatus{}
	}
	ready := p.opened.Load() && last.ready
	e := l.observer
	e.mu.Lock()
	defer e.mu.Unlock()
	d := gateStatus{Available: true, Ready: ready, Observed: e.observed, Blocked: e.injection.blocked, Failures: e.failures}
	for _, n := range e.denials {
		d.Denied += n
	}
	return d
}
