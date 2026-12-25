package gateman

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestRequireGuard(t *testing.T) {
	guard := (&ipGuardTestFake{}).guard()
	for _, c := range []struct {
		name, relay string
		guard       *ipGuard
		want        error
	}{
		{"통문", serveTongmunRelay, guard, nil},
		{"통문에 IP 방어 없음", serveTongmunRelay, nil, errServeConfig},
		{"웹사이트", "", guard, nil},
		{"웹사이트에 IP 방어 없음", "", nil, nil},
	} {
		if err := (&servedEntry{relay: c.relay}).requireGuard(c.guard); err != c.want {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
}

func TestReadinessHandler(t *testing.T) {
	for _, c := range []struct {
		name, method, target string
		opened, ready        bool
		status, checks       int
	}{
		{"준비됨", http.MethodGet, "/readyz", true, true, http.StatusOK, 1},
		{"방어 장애", http.MethodGet, "/readyz", true, false, http.StatusServiceUnavailable, 1},
		{"리스너 열기 전", http.MethodGet, "/readyz", false, true, http.StatusServiceUnavailable, 0},
		{"HEAD", http.MethodHead, "/readyz", true, true, http.StatusMethodNotAllowed, 0},
		{"POST", http.MethodPost, "/readyz", true, true, http.StatusMethodNotAllowed, 0},
		{"루트", http.MethodGet, "/", true, true, http.StatusNotFound, 0},
		{"끝 슬래시", http.MethodGet, "/readyz/", true, true, http.StatusNotFound, 0},
		{"쿼리", http.MethodGet, "/readyz?a=b", true, true, http.StatusNotFound, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			checks := 0
			p := &readiness{check: func(ctx context.Context) bool {
				checks++
				if _, limited := ctx.Deadline(); !limited {
					t.Error("확인에 기한이 없음")
				}
				return c.ready
			}}
			p.opened.Store(c.opened)
			w := httptest.NewRecorder()
			p.ServeHTTP(w, httptest.NewRequest(c.method, c.target, nil))
			if w.Code != c.status || checks != c.checks || w.Body.Len() != 0 {
				t.Errorf("상태 %d, 확인 %d번, 본문 %d바이트", w.Code, checks, w.Body.Len())
			}
		})
	}
}

// readinessTestListener는 네트워크 없이 메모리 연결을 받는다.
type readinessTestListener struct {
	serveTestListener
	conns chan net.Conn
}

func (l *readinessTestListener) Accept() (net.Conn, error) {
	if l.fail != nil {
		return nil, l.fail
	}
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// readinessTestBench는 메모리 리스너만 여는 통문 진입점이다. synctest 안에서 만든다.
type readinessTestBench struct {
	refuse, broken string        // 열기와 연결 수락에 실패할 주소
	hold           chan struct{} // nil이 아니면 원문 전달 리스너를 열 때 닫히기를 기다린다.
	runs, stopped  atomic.Int64  // 동기화를 시작하고 끝낸 횟수
	probe          *readinessTestListener

	mu     sync.Mutex
	opened []string
	closed map[string]chan struct{}
}

func (b *readinessTestBench) listen(address string) (net.Listener, error) {
	if address == b.refuse {
		return nil, errIPGuardTest
	}
	if address == serveRelayAddress && b.hold != nil {
		<-b.hold
	}
	l := &readinessTestListener{conns: make(chan net.Conn)}
	l.serveTestListener.closed = make(chan struct{})
	if address == b.broken {
		l.fail = errIPGuardTest
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if address == readinessAddress {
		b.probe = l
	}
	if b.closed == nil {
		b.closed = map[string]chan struct{}{}
	}
	b.opened = append(b.opened, address)
	b.closed[address] = l.serveTestListener.closed
	return l, nil
}

func (b *readinessTestBench) start(ctx context.Context, e *servedEntry, ready func(context.Context) bool) <-chan error {
	guard := (&ipGuardTestFake{}).guard()
	guard.syncRun = func(ctx context.Context) {
		b.runs.Add(1)
		<-ctx.Done()
		b.stopped.Add(1)
	}
	result := make(chan error, 1)
	go func() { result <- e.runGuarded(ctx, b.listen, guard, ready) }()
	return result
}

func (b *readinessTestBench) check(t *testing.T, step string, want ...string) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	if !slices.Equal(b.opened, want) {
		t.Errorf("%s: 연 리스너 %v, want %v", step, b.opened, want)
	}
}

// finish는 run이 돌아온 뒤 리스너와 동기화가 모두 정리됐는지 본다.
func (b *readinessTestBench) finish(t *testing.T, result <-chan error, want error, runs int64) {
	t.Helper()
	synctest.Wait()
	select {
	case err := <-result:
		if err != want {
			t.Errorf("err = %v, want %v", err, want)
		}
	default:
		t.Fatal("끝나지 않음")
	}
	if b.runs.Load() != runs || b.stopped.Load() != runs {
		t.Errorf("동기화 시작 %d번, 종료 %d번, want %d", b.runs.Load(), b.stopped.Load(), runs)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for address, closed := range b.closed {
		select {
		case <-closed:
		default:
			t.Errorf("%s가 닫히지 않음", address)
		}
	}
}

// get은 준비 확인 리스너에 메모리 연결로 요청한다.
func (b *readinessTestBench) get(t *testing.T, step string, want int) {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			near, far := net.Pipe()
			select {
			case b.probe.conns <- far:
				return near, nil
			case <-b.probe.closed:
				return nil, net.ErrClosed
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	}}
	response, err := client.Get("http://probe.example.invalid" + readinessPath)
	if err != nil {
		t.Fatalf("%s: 답을 받지 못함", step)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != want || len(body) != 0 {
		t.Errorf("%s: 상태 %d, want %d, 본문 %d바이트", step, response.StatusCode, want, len(body))
	}
}

func TestRunGuardedReadiness(t *testing.T) {
	_, cert, _ := relayTestCerts(t)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var ready atomic.Bool
		b := &readinessTestBench{hold: make(chan struct{})}
		e := &servedEntry{cert: cert, handler: http.NotFoundHandler(), relay: serveTongmunRelay}
		result := b.start(ctx, e, func(context.Context) bool { return ready.Load() })

		synctest.Wait()
		b.check(t, "준비 전", readinessAddress)
		b.get(t, "준비 전", http.StatusServiceUnavailable)
		time.Sleep(10 * readinessInterval)
		synctest.Wait()
		b.check(t, "재시도 중", readinessAddress)

		ready.Store(true)
		time.Sleep(readinessInterval)
		synctest.Wait()
		b.check(t, "외부 리스너를 여는 중", readinessAddress, serveHTTPSAddress)
		b.get(t, "외부 리스너를 여는 중", http.StatusServiceUnavailable)

		close(b.hold)
		synctest.Wait()
		all := []string{readinessAddress, serveHTTPSAddress, serveRelayAddress}
		b.check(t, "준비됨", all...)
		b.get(t, "준비됨", http.StatusOK)
		ready.Store(false)
		b.get(t, "장애", http.StatusServiceUnavailable)
		ready.Store(true)
		b.get(t, "복구", http.StatusOK)
		b.check(t, "복구", all...)

		cancel()
		b.finish(t, result, nil, 1)
	})
}

// 확인이 응답하지 않아도 기한 뒤에 다시 시도한다.
func TestReadinessWaitRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		calls := 0
		p := &readiness{check: func(ctx context.Context) bool {
			if calls++; calls == 1 {
				<-ctx.Done()
				return false
			}
			return calls == 3
		}}
		begin := time.Now()
		if !p.wait(t.Context()) || calls != 3 || time.Since(begin) != ipGuardTimeout+2*readinessInterval {
			t.Errorf("확인 %d번, %v 걸림", calls, time.Since(begin))
		}
	})
}

func TestRunGuardedStops(t *testing.T) {
	_, cert, _ := relayTestCerts(t)
	yes := func(context.Context) bool { return true }
	no := func(context.Context) bool { return false }
	hang := func(ctx context.Context) bool { <-ctx.Done(); return false }
	const probe, https, raw = readinessAddress, serveHTTPSAddress, serveRelayAddress
	for _, c := range []struct {
		name           string
		ready          func(context.Context) bool
		refuse, broken string
		cancel         bool
		opened         []string
		runs           int64
		want           error
	}{
		{"대기 중 취소", no, "", "", true, []string{probe}, 1, nil},
		{"확인 중 취소", hang, "", "", true, []string{probe}, 1, nil},
		{"대기 중 준비 확인 중단", no, "", probe, false, []string{probe}, 1, errReadinessServe},
		{"준비 확인 열기 실패", yes, probe, "", false, nil, 0, errServeListen},
		{"HTTPS 열기 실패", yes, https, "", false, []string{probe}, 1, errServeListen},
		{"원문 전달 열기 실패", yes, raw, "", false, []string{probe, https}, 1, errServeListen},
		{"HTTPS 중단", yes, "", https, false, []string{probe, https, raw}, 1, errEntryServe},
		{"원문 전달 중단", yes, "", raw, false, []string{probe, https, raw}, 1, errRelayAccept},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				b := &readinessTestBench{refuse: c.refuse, broken: c.broken}
				e := &servedEntry{cert: cert, handler: http.NotFoundHandler(), relay: serveTongmunRelay}
				result := b.start(ctx, e, c.ready)
				synctest.Wait()
				if c.cancel {
					select {
					case <-result:
						t.Fatal("취소 전에 끝남")
					default:
					}
					cancel()
				}
				b.finish(t, result, c.want, c.runs)
				b.check(t, "종료", c.opened...)
			})
		})
	}
}

// 독립 웹사이트는 IP 방어가 있어도 기다리지 않고 준비 확인 리스너를 열지 않는다.
func TestRunWebsiteGuard(t *testing.T) {
	_, cert, _ := relayTestCerts(t)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		b := &readinessTestBench{}
		observer := newEntryObserver(nil)
		observer.guard = (&ipGuardTestFake{}).guard()
		e := &servedEntry{cert: cert, handler: http.NotFoundHandler(), observer: observer}
		result := make(chan error, 1)
		go func() { result <- e.run(ctx, b.listen) }()
		synctest.Wait()
		b.check(t, "웹사이트", serveHTTPSAddress)
		cancel()
		b.finish(t, result, nil, 0)
	})
}

// 종료는 진행 중인 확인을 취소하고 끝나기를 기다린다. 그 뒤에 장부를 닫을 수 있다.
// 뮤텍스를 기다리는 동안에는 synctest의 시계가 흐르지 않으므로 실제 시계를 쓴다.
func TestReadinessServeWaitsForCheck(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	checking := make(chan struct{})
	var checked atomic.Bool
	p := &readiness{check: func(ctx context.Context) bool {
		close(checking)
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		checked.Store(true)
		return false
	}}
	p.opened.Store(true)
	b := &readinessTestBench{}
	listener, err := b.listen(readinessAddress)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		err := p.serve(ctx, listener)
		if !checked.Load() {
			err = errors.New("확인이 끝나기 전에 돌아옴")
		}
		result <- err
	}()
	near, far := net.Pipe()
	defer near.Close()
	near.SetDeadline(time.Now().Add(relayTestWait))
	select {
	case b.probe.conns <- far:
	case <-time.After(relayTestWait):
		t.Fatal("연결을 받지 않음")
	}
	if _, err := io.WriteString(near, "GET /readyz HTTP/1.1\r\nHost: probe.example.invalid\r\n\r\n"); err != nil {
		t.Fatal("요청을 보내지 못함")
	}
	select {
	case <-checking:
	case <-time.After(relayTestWait):
		t.Fatal("확인을 시작하지 않음")
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(relayTestWait):
		t.Fatal("끝나지 않음")
	}
}
