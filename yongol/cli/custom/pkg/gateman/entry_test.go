package gateman

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// entryTestStart는 루프백 진입점을 열고 주소, 신뢰할 CA, 정상 종료를 확인하는 함수를 돌려준다.
func entryTestStart(t *testing.T, h http.Handler) (string, *x509.CertPool, func()) {
	t.Helper()
	pool, cert, _ := relayTestCerts(t)
	listener := relayTestListen(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	result := make(chan error, 1)
	go func() { result <- serveEntry(ctx, listener, cert, h) }()
	return listener.Addr().String(), pool, func() {
		t.Helper()
		cancel()
		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("serveEntry = %v", err)
			}
		case <-time.After(relayTestWait):
			t.Fatal("serveEntry가 끝나지 않음")
		}
	}
}

func entryTestDial(t *testing.T, address string, pool *x509.CertPool) *tls.Conn {
	t.Helper()
	conn := tls.Client(relayTestDial(t, address), &tls.Config{
		RootCAs: pool, ServerName: "tongmun.test", NextProtos: []string{"h2", "http/1.1"},
	})
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	return conn
}

func entryTestWait(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(relayTestWait):
		t.Fatalf("기한 초과: %s", what)
	}
}

func TestServeEntryBoundary(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)

	var reached atomic.Int32
	origin, roots := proxyTestUpstream(t, func(http.ResponseWriter, *http.Request) { reached.Add(1) })
	address, pool, stop := entryTestStart(t, proxyTestHandler(t, origin, roots, func(*http.Request) {}))

	old := tls.Client(relayTestDial(t, address), &tls.Config{
		RootCAs: pool, ServerName: "tongmun.test", MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
	})
	if err := old.Handshake(); err == nil {
		t.Error("TLS 1.2를 허용함")
	}

	conn := entryTestDial(t, address, pool)
	if state := conn.ConnectionState(); state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "http/1.1" {
		t.Errorf("협상 결과: %x %q", state.Version, state.NegotiatedProtocol)
	}
	stream := bufio.NewReader(conn)
	for _, c := range []struct {
		request string
		status  int
	}{
		{"OPTIONS * HTTP/1.1\r\nHost: " + proxyTestHost + "\r\n\r\n", http.StatusBadRequest},
		{"GET /?token=synthetic HTTP/1.1\r\nHost: other.test\r\n\r\n", http.StatusMisdirectedRequest},
	} {
		if _, err := io.WriteString(conn, c.request); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(stream, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != c.status {
			t.Errorf("%q: 상태 %d, want %d", c.request, response.StatusCode, c.status)
		}
	}
	stop()
	if reached.Load() != 0 {
		t.Error("거절한 요청이 업스트림에 도착함")
	}
	if logs.Len() != 0 {
		t.Errorf("표준 로그에 %d바이트가 남음", logs.Len())
	}
}

func TestServeEntryStreamsBody(t *testing.T) {
	first := make(chan struct{})
	origin, roots := proxyTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		head := make([]byte, 3)
		if _, err := io.ReadFull(r.Body, head); err != nil {
			return
		}
		close(first)
		rest, _ := io.ReadAll(r.Body)
		w.Write(append(head, rest...))
	})
	address, pool, stop := entryTestStart(t, proxyTestHandler(t, origin, roots, func(*http.Request) {}))
	conn := entryTestDial(t, address, pool)
	if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: "+proxyTestHost+
		"\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n"); err != nil {
		t.Fatal(err)
	}
	entryTestWait(t, first, "업로드 중 첫 조각 전달")
	if _, err := io.WriteString(conn, "3\r\ntwo\r\n0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if body, err := io.ReadAll(response.Body); err != nil || string(body) != "onetwo" {
		t.Fatalf("응답 %q: %v", body, err)
	}
	stop()
}

// 브라우저가 알림을 읽지 않아 중계의 쓰기가 막힌 상태에서도 취소가 끝나야 한다.
func TestServeEntryCancelsStalledSocket(t *testing.T) {
	stalled, released := make(chan struct{}), make(chan error, 1)
	origin, roots := proxyTestUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
			"Sec-WebSocket-Accept: "+browserTestAccept+"\r\n\r\n")
		for chunk := make([]byte, 1<<20); err == nil; {
			conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			_, err = conn.Write(chunk)
		}
		conn.SetReadDeadline(time.Now().Add(relayTestWait))
		close(stalled)
		_, err = conn.Read(make([]byte, 1))
		released <- err
	})
	address, pool, stop := entryTestStart(t, browserTestHandler(t, origin, roots, func(*http.Request) {}))
	conn := entryTestDial(t, address, pool)
	r := browserTestRequest(http.MethodGet, "/ws/tongmun")
	if err := r.Write(conn); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), r)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("업그레이드 실패: %d", response.StatusCode)
	}
	entryTestWait(t, stalled, "쓰기 막힘")
	stop()
	if err := <-released; err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("통문 연결이 닫히지 않음: %v", err)
	}
	conn.SetDeadline(time.Now().Add(relayTestWait))
	if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("브라우저 연결이 닫히지 않음")
	}
}

func TestServeEntryWaitsForHandler(t *testing.T) {
	started := make(chan struct{})
	var finished atomic.Bool
	address, pool, stop := entryTestStart(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		time.Sleep(50 * time.Millisecond)
		finished.Store(true)
	}))
	conn := entryTestDial(t, address, pool)
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+proxyTestHost+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	entryTestWait(t, started, "핸들러 시작")
	stop()
	if !finished.Load() {
		t.Error("핸들러가 끝나기 전에 반환함")
	}
	if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		conn.Close()
		t.Error("리스너가 닫히지 않음")
	}
}

func TestServeEntryErrors(t *testing.T) {
	_, cert, _ := relayTestCerts(t)
	h := http.NotFoundHandler()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	closed := relayTestListen(t)
	closed.Close()
	if err := serveEntry(ctx, closed, cert, h); err != errEntryServe {
		t.Errorf("닫힌 리스너: %v", err)
	}
	if err := serveEntry(ctx, relayTestListen(t), tls.Certificate{}, h); err != errEntryConfig {
		t.Errorf("빈 인증서: %v", err)
	}
	if err := serveEntry(ctx, relayTestListen(t), cert, nil); err != errEntryConfig {
		t.Errorf("빈 핸들러: %v", err)
	}
	cancel()
	if err := serveEntry(ctx, relayTestListen(t), cert, h); err != nil {
		t.Errorf("시작 전에 취소: %v", err)
	}
}

// entryTestPipe는 가상 시계 시험에서 net.Pipe 연결을 내주는 리스너다.
type entryTestPipe struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *entryTestPipe) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *entryTestPipe) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *entryTestPipe) Addr() net.Addr { return &net.TCPAddr{} }

// offer는 연결 하나를 건네고 진입점이 바로 수락했는지 돌려준다. synctest 안에서만 쓴다.
func (l *entryTestPipe) offer(t *testing.T) (net.Conn, bool) {
	t.Helper()
	synctest.Wait()
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	select {
	case l.conns <- server:
		return client, true
	default:
		return nil, false
	}
}

func TestEntryListenerReturnsSlot(t *testing.T) {
	inner := &entryTestPipe{conns: make(chan net.Conn, 2), done: make(chan struct{})}
	l := newEntryListener(inner)
	defer l.Close()
	var conns []net.Conn
	for range 2 {
		client, server := net.Pipe()
		defer client.Close()
		inner.conns <- server
		conn, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conns = append(conns, conn)
	}
	conns[0].Close()
	conns[0].Close()
	if n := len(l.slots); n != 1 {
		t.Errorf("한 연결을 두 번 닫은 뒤 차지한 자리 = %d, want 1", n)
	}
	inner.Close()
	if _, err := l.Accept(); err != net.ErrClosed {
		t.Errorf("수락 오류 = %v", err)
	}
	if n := len(l.slots); n != 1 {
		t.Errorf("수락 실패 뒤 차지한 자리 = %d, want 1", n)
	}
}

// 핸드셰이크를 시작하지 않은 연결도 자리를 차지하고, 기한이 지나면 돌려준다.
func TestServeEntryLimitsHandshakes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, cert, _ := relayTestCerts(t)
		listener := &entryTestPipe{conns: make(chan net.Conn), done: make(chan struct{})}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- serveEntry(ctx, listener, cert, http.NotFoundHandler()) }()

		for i := range relayLimit {
			if _, ok := listener.offer(t); !ok {
				t.Fatalf("%d번째 연결을 수락하지 않음", i+1)
			}
		}
		if _, ok := listener.offer(t); ok {
			t.Error("상한을 넘겨 수락함")
		}
		time.Sleep(entryHeaderWait)
		if _, ok := listener.offer(t); !ok {
			t.Error("핸드셰이크 기한 뒤에도 자리가 나지 않음")
		}
		cancel()
		if err := <-result; err != nil {
			t.Errorf("serveEntry = %v", err)
		}
	})
}

// 업그레이드한 연결은 닫힐 때까지 자리를 차지하고, 자리를 기다리는 중에도 취소가 끝나야 한다.
func TestServeEntryLimitsUpgraded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool, cert, _ := relayTestCerts(t)
		listener := &entryTestPipe{conns: make(chan net.Conn), done: make(chan struct{})}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			io.Copy(io.Discard, conn)
		})
		result := make(chan error, 1)
		go func() { result <- serveEntry(ctx, listener, cert, handler) }()

		var closed sync.WaitGroup
		upgrade := func() net.Conn {
			t.Helper()
			raw, ok := listener.offer(t)
			if !ok {
				t.Fatal("상한 안의 연결을 수락하지 않음")
			}
			conn := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "tongmun.test"})
			if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+proxyTestHost+
				"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("업그레이드 실패: %d", response.StatusCode)
			}
			// 계속 읽어 서버의 TLS 종료 알림이 막히지 않게 한다. 서버가 연결을 닫으면 끝난다.
			closed.Go(func() { io.Copy(io.Discard, conn) })
			return conn
		}

		first := upgrade()
		for range relayLimit - 1 {
			upgrade()
		}
		time.Sleep(2 * entryIdleWait)
		if _, ok := listener.offer(t); ok {
			t.Error("상한을 넘겨 수락함")
		}
		first.Close()
		upgrade() // 돌려받은 자리를 다시 채운다.
		if _, ok := listener.offer(t); ok {
			t.Error("연결 하나를 닫고 두 자리가 남")
		}
		cancel()
		if err := <-result; err != nil {
			t.Errorf("serveEntry = %v", err)
		}
		closed.Wait()
	})
}

func TestServeEntryHeaderLimit(t *testing.T) {
	var reached atomic.Int32
	address, pool, stop := entryTestStart(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	for _, c := range []struct {
		size, status int
	}{
		{entryHeaderMax - 1<<10, http.StatusOK},
		{entryHeaderMax + 8<<10, http.StatusRequestHeaderFieldsTooLarge},
	} {
		conn := entryTestDial(t, address, pool)
		if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+proxyTestHost+
			"\r\nX-Synthetic: "+string(bytes.Repeat([]byte("a"), c.size))+"\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != c.status {
			t.Errorf("헤더 %d바이트: 상태 %d, want %d", c.size, response.StatusCode, c.status)
		}
	}
	stop()
	if n := reached.Load(); n != 1 {
		t.Errorf("핸들러 호출 = %d, want 1", n)
	}
}

func TestServeEntryHeaderDeadline(t *testing.T) {
	for _, c := range []struct {
		name      string
		handshake bool
	}{{"핸드셰이크 없음", false}, {"헤더 일부", true}} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pool, cert, _ := relayTestCerts(t) // 유효기간을 가상 시계에 맞춘다.
				listener := &entryTestPipe{conns: make(chan net.Conn), done: make(chan struct{})}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				result := make(chan error, 1)
				go func() { result <- serveEntry(ctx, listener, cert, http.NotFoundHandler()) }()

				client, server := net.Pipe()
				defer client.Close()
				listener.conns <- server
				start := time.Now()
				if c.handshake {
					client = tls.Client(client, &tls.Config{RootCAs: pool, ServerName: "tongmun.test"})
					if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: gate"); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := client.Read(make([]byte, 1)); err == nil {
					t.Error("미완성 요청에 답함")
				}
				if waited := time.Since(start); waited != entryHeaderWait {
					t.Errorf("대기 시간 = %v", waited)
				}
				cancel()
				if err := <-result; err != nil {
					t.Errorf("serveEntry = %v", err)
				}
			})
		})
	}
}
