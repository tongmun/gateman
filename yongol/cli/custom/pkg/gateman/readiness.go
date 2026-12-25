package gateman

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	readinessAddress  = ":8081" // 클러스터 내부의 준비 확인 전용
	readinessPath     = "/readyz"
	readinessInterval = time.Second // 처음 준비될 때까지 다시 확인하는 간격
)

// 오류에는 주소나 원래 오류를 담지 않는다.
var errReadinessServe = errors.New("gateman: 준비 확인 수신 실패")

// requireGuard는 IP 방어 설정이 없는 통문 진입점의 기동을 막는다. 독립 웹사이트는 IP 방어 없이도 연다.
func (e *servedEntry) requireGuard(guard *ipGuard) error {
	if guard == nil && e.guarded() {
		return errServeConfig
	}
	return nil
}

// readiness는 외부 리스너가 모두 열렸고 IP 방어가 지금 준비됐는지 답한다.
type readiness struct {
	last   atomic.Pointer[readinessSample]
	check  func(context.Context) bool
	opened atomic.Bool // 외부 리스너를 모두 연 뒤에만 참이다.
}

// 상태 화면은 이 결과만 읽는다. 화면 조회가 DB 검사나 TLS 연결을 일으키지 않는다.
type readinessSample struct {
	checked time.Time
	ready   bool
}

func (p *readiness) ok(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, ipGuardTimeout)
	defer cancel()
	result := p.check(ctx)
	p.last.Store(&readinessSample{time.Now(), result})
	return result
}

// wait는 IP 방어가 준비될 때까지 다시 확인한다. ctx가 먼저 끝나면 false다.
func (p *readiness) wait(ctx context.Context) bool {
	for ctx.Err() == nil {
		if p.ok(ctx) {
			return ctx.Err() == nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(readinessInterval):
		}
	}
	return false
}

// ServeHTTP는 GET /readyz에만 200이나 503으로 답한다. 이유는 응답과 로그에 남기지 않는다.
func (p *readiness) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.RequestURI != readinessPath:
		w.WriteHeader(http.StatusNotFound)
	case r.Method != http.MethodGet:
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
	case p.opened.Load() && p.ok(r.Context()):
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

// serve는 준비 확인만 받는다. listener는 항상 닫는다.
// ctx가 취소되면 연결을 끊고, 장부를 쓰는 확인이 모두 끝난 뒤 nil을 반환한다.
func (p *readiness) serve(ctx context.Context, listener net.Listener) error {
	serving, cancel := context.WithCancel(ctx)
	defer cancel()

	var active sync.RWMutex // 핸들러는 읽기 잠금을 쥐고, 종료는 쓰기 잠금으로 모두 끝나기를 기다린다.
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			active.RLock()
			defer active.RUnlock()
			if serving.Err() != nil {
				panic(http.ErrAbortHandler)
			}
			p.ServeHTTP(w, r)
		}),
		ReadTimeout:    entryHeaderWait,
		WriteTimeout:   entryHeaderWait,
		IdleTimeout:    entryIdleWait,
		MaxHeaderBytes: entryHeaderMax,
		// OPTIONS *에도 서버가 대신 200으로 답하지 않게 한다.
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     log.New(io.Discard, "", 0),
		BaseContext:                  func(net.Listener) context.Context { return serving },
	}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()

	server.Serve(newEntryListener(listener)) // 항상 오류를 반환하며, 원인은 ctx로 가린다.
	stopped := ctx.Err() != nil
	cancel()
	server.Close()
	active.Lock()
	defer active.Unlock()
	if stopped {
		return nil
	}
	return errReadinessServe
}
