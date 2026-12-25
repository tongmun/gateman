package gateman

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const (
	entryTestFilePut = "PUT " + enforcementFileTarget + " HTTP/1.1\r\nHost: " + proxyTestHost + "\r\n"
	entryTestOctet   = "Content-Type: application/octet-stream\r\n"
)

// entryTestVirtual은 가상 시계 안에서 실제 기한을 쓰는 진입점에 연결한다. synctest 안에서만 쓴다.
func entryTestVirtual(t *testing.T, h http.Handler) (*tls.Conn, func()) {
	t.Helper()
	pool, cert, _ := relayTestCerts(t)
	listener := &entryTestPipe{conns: make(chan net.Conn), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	result := make(chan error, 1)
	go func() { result <- serveEntry(ctx, listener, cert, h) }()
	raw, ok := listener.offer(t)
	if !ok {
		t.Fatal("연결을 수락하지 않음")
	}
	conn := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "tongmun.test"})
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	return conn, func() {
		t.Helper()
		// 아무도 읽지 않는 TLS 종료 알림이 잠금을 쥔 채 막히면 가상 시계가 멈춘다.
		raw.Close()
		// net/http가 CloseWrite 후 기다리는 가상 종료 시간도 소진한다.
		defer time.Sleep(time.Second)
		cancel()
		if err := <-result; err != nil {
			t.Errorf("serveEntry = %v", err)
		}
	}
}

func entryTestSend(t *testing.T, w io.Writer, text string) {
	t.Helper()
	if _, err := io.WriteString(w, text); err != nil {
		t.Fatal(err)
	}
}

// entryTestAnswer는 상태를 확인하고 응답 본문과 연결을 닫겠다는 표시를 돌려준다.
func entryTestAnswer(t *testing.T, stream *bufio.Reader, status int) (string, bool) {
	t.Helper()
	response, err := http.ReadResponse(stream, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != status {
		t.Errorf("상태 %d, want %d", response.StatusCode, status)
	}
	return string(body), response.Close
}

// entryTestEcho는 본문을 다 읽으면 되돌려 주고, 읽지 못하면 프록시처럼 502로 답한다.
var entryTestEcho = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	w.Write(body)
})

// 조금씩 계속 보내도 일반 본문의 기한은 늘지 않고, 실제 검사 프록시의 400이 408로 바뀐다.
func TestEntryBodyTotalDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// 본문을 다 받기 전에 끝나므로 원본에는 연결하지 않는다.
		h, err := serveProxy(serveConfig{
			mode: serveModeTongmun, host: proxyTestHost, upstream: "https://up.test", policy: serveModeTongmun,
		}, x509.NewCertPool(), newEntryObserver(mustContract(t)))
		if err != nil {
			t.Fatal(err)
		}
		conn, stop := entryTestVirtual(t, h)
		start := time.Now()
		entryTestSend(t, conn, "POST /v1/messages HTTP/1.1\r\nHost: "+proxyTestHost+
			"\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
		for range 3 {
			time.Sleep(4 * time.Second)
			entryTestSend(t, conn, " ")
		}
		stream := bufio.NewReader(conn)
		if _, closing := entryTestAnswer(t, stream, http.StatusRequestTimeout); !closing {
			t.Error("기한을 넘긴 연결을 유지함")
		}
		if waited := time.Since(start); waited != 15*time.Second {
			t.Errorf("대기 시간 = %v", waited)
		}
		if _, err := stream.ReadByte(); err != io.EOF {
			t.Errorf("응답 뒤 읽기 = %v", err)
		}
		stop()
	})
}

func TestEntryFileDeadline(t *testing.T) {
	const length = "Content-Length: 5\r\n"
	for _, c := range []struct {
		name, head, first string
		wait              time.Duration
	}{
		{"파일", entryTestFilePut + entryTestOctet + length, "a", 60 * time.Second},
		{"다른 메서드", "POST" + strings.TrimPrefix(entryTestFilePut, "PUT") + entryTestOctet + length, "a", 15 * time.Second},
		{"다른 경로", strings.Replace(entryTestFilePut, "content", "other", 1) + entryTestOctet + length, "a", 15 * time.Second},
		{"끝 빗금", strings.Replace(entryTestFilePut, "content", "content/", 1) + entryTestOctet + length, "a", 15 * time.Second},
		{"인코딩한 경로", strings.Replace(entryTestFilePut, "files/", "files%2F", 1) + entryTestOctet + length, "a", 15 * time.Second},
		{"다른 매체", entryTestFilePut + "Content-Type: text/plain\r\n" + length, "a", 15 * time.Second},
		{"매체 파라미터", entryTestFilePut + "Content-Type: application/octet-stream; a=b\r\n" + length, "a", 15 * time.Second},
		{"미상 길이", entryTestFilePut + entryTestOctet + "Transfer-Encoding: chunked\r\n", "1\r\na\r\n", 15 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, stop := entryTestVirtual(t, entryTestEcho)
				start := time.Now()
				entryTestSend(t, conn, c.head+"\r\n"+c.first)
				entryTestAnswer(t, bufio.NewReader(conn), http.StatusRequestTimeout)
				if waited := time.Since(start); waited != c.wait {
					t.Errorf("대기 시간 = %v, want %v", waited, c.wait)
				}
				stop()
			})
		})
	}
}

// 파일은 데이터가 계속 오면 60초를 넘겨도 끝까지 받는다.
func TestEntryFileExtendsOnProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, stop := entryTestVirtual(t, entryTestEcho)
		entryTestSend(t, conn, entryTestFilePut+entryTestOctet+"Content-Length: 5\r\n\r\na")
		for _, part := range []string{"b", "c", "d", "e"} {
			time.Sleep(40 * time.Second)
			entryTestSend(t, conn, part)
		}
		if body, _ := entryTestAnswer(t, bufio.NewReader(conn), http.StatusOK); body != "abcde" {
			t.Errorf("응답 본문 %q", body)
		}
		stop()
	})
}

// 본문을 다 받은 뒤 원본이 오래 걸려도 본문 기한이 요청을 취소하지 않는다.
func TestEntryBodyDeadlineEndsWithBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, stop := entryTestVirtual(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			select {
			case <-r.Context().Done():
				w.WriteHeader(http.StatusBadGateway)
			case <-time.After(10 * time.Minute):
				w.WriteHeader(http.StatusCreated)
			}
		}))
		stream := bufio.NewReader(conn)
		for range 2 { // 같은 연결의 다음 요청도 그대로 처리한다.
			entryTestSend(t, conn, "POST / HTTP/1.1\r\nHost: "+proxyTestHost+"\r\nContent-Length: 1\r\n\r\na")
			if _, closing := entryTestAnswer(t, stream, http.StatusCreated); closing {
				t.Error("정상 요청의 연결을 닫음")
			}
		}
		stop()
	})
}

// 읽지 않고 거절한 요청은 원래 상태를 유지하고, 남은 본문을 버리는 시간도 제한한다.
func TestEntryUnreadBodyDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, stop := entryTestVirtual(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))
		start := time.Now()
		entryTestSend(t, conn, entryTestFilePut+entryTestOctet+"Content-Length: 5\r\n\r\na")
		if _, closing := entryTestAnswer(t, bufio.NewReader(conn), http.StatusForbidden); !closing {
			t.Error("본문이 남은 연결을 유지함")
		}
		if waited := time.Since(start); waited > 15*time.Second {
			t.Errorf("대기 시간 = %v", waited)
		}
		stop()
	})
}

// 한 방향만 움직여도 연결을 유지하고, 양방향이 모두 멈춘 지 5분이 되면 닫는다.
func TestEntrySocketIdle(t *testing.T) {
	const (
		steps = 5
		pause = 4 * time.Minute
	)
	for _, c := range []struct {
		name string
		push bool // 서버만 보낸다.
	}{{"요청자만 보냄", false}, {"서버만 보냄", true}} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				conn, stop := entryTestVirtual(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						return
					}
					defer conn.Close()
					io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
					if c.push {
						for range steps {
							time.Sleep(pause)
							io.WriteString(conn, "a")
						}
					}
					io.Copy(io.Discard, conn)
				}))
				entryTestSend(t, conn, "GET / HTTP/1.1\r\nHost: "+proxyTestHost+
					"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
				stream := bufio.NewReader(conn)
				response, err := http.ReadResponse(stream, nil)
				if err != nil {
					t.Fatal(err)
				}
				if response.StatusCode != http.StatusSwitchingProtocols {
					t.Fatalf("업그레이드 실패: %d", response.StatusCode)
				}
				for i := range steps {
					if c.push {
						_, err = stream.ReadByte()
					} else {
						time.Sleep(pause)
						_, err = io.WriteString(conn, "a")
					}
					if err != nil {
						t.Fatalf("%d번째 데이터: %v", i+1, err)
					}
				}
				last := time.Now()
				if _, err := stream.ReadByte(); err != io.EOF {
					t.Errorf("유휴 연결 읽기 = %v", err)
				}
				if waited := time.Since(last); waited != 5*time.Minute {
					t.Errorf("유휴 시간 = %v", waited)
				}
				stop()
			})
		})
	}
}

// entryTestFront는 기한을 줄인 루프백 진입점에 연결한다.
func entryTestFront(t *testing.T, h http.Handler, waits entryWaits) *tls.Conn {
	t.Helper()
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		waits.serve(h, r.Context().Value(entryConnKey{}).(net.Conn), w, r)
	}))
	front.Config.ErrorLog = log.New(io.Discard, "", 0)
	front.Config.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		return context.WithValue(ctx, entryConnKey{}, conn)
	}
	front.StartTLS()
	t.Cleanup(front.Close)
	trust := x509.NewCertPool()
	trust.AddCert(front.Certificate())
	conn, err := tls.Dial("tcp", front.Listener.Addr().String(), &tls.Config{RootCAs: trust})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(relayTestWait))
	return conn
}

// 전달 중에 멈춘 파일은 프록시의 502가 아니라 408로 끝나고, 원본은 완성된 본문을 받지 않는다.
func TestEntryFileDeadlineThroughProxy(t *testing.T) {
	received := make(chan error, 1)
	h, _ := injectionProxyHandler(t, serveModeTongmun, enforcementContract(t), func(_ http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(io.Discard, r.Body)
		received <- err
	})
	conn := entryTestFront(t, h, entryWaits{body: relayTestWait, file: 200 * time.Millisecond, socket: relayTestWait})
	entryTestSend(t, conn, entryTestFilePut+entryTestOctet+"Content-Length: 6\r\n\r\none")
	if _, closing := entryTestAnswer(t, bufio.NewReader(conn), http.StatusRequestTimeout); !closing {
		t.Error("기한을 넘긴 연결을 유지함")
	}
	select {
	case err := <-received:
		if err == nil {
			t.Error("원본이 잘린 본문을 완성된 것으로 받음")
		}
	case <-time.After(relayTestWait):
		t.Error("원본의 읽기가 끝나지 않음")
	}
}

// 실제 프록시에서도 알림이 오는 동안 유지하고, 멈추면 브라우저와 통문 연결을 모두 닫는다.
func TestEntrySocketIdleThroughProxy(t *testing.T) {
	const pushes = 20
	released := make(chan error, 1)
	origin, roots := proxyTestUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(relayTestWait))
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
			"Sec-WebSocket-Accept: "+browserTestAccept+"\r\n\r\n")
		for range pushes {
			time.Sleep(50 * time.Millisecond)
			io.WriteString(conn, browserTestPush)
		}
		_, err = conn.Read(make([]byte, 1))
		released <- err
	})
	conn := entryTestFront(t, browserTestHandler(t, origin, roots, func(*http.Request) {}),
		entryWaits{body: relayTestWait, file: relayTestWait, socket: 500 * time.Millisecond})
	r := browserTestRequest(http.MethodGet, "/ws/tongmun")
	if err := r.Write(conn); err != nil {
		t.Fatal(err)
	}
	stream := bufio.NewReader(conn)
	response, err := http.ReadResponse(stream, r)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("업그레이드 실패: %d", response.StatusCode)
	}
	if _, err := io.ReadFull(stream, make([]byte, pushes*len(browserTestPush))); err != nil {
		t.Fatalf("유휴 기한보다 긴 알림을 받지 못함: %v", err)
	}
	if _, err := stream.ReadByte(); err != io.EOF {
		t.Errorf("유휴 연결 읽기 = %v", err)
	}
	select {
	case err := <-released:
		if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("통문 연결이 닫히지 않음: %v", err)
		}
	case <-time.After(relayTestWait):
		t.Error("통문 연결이 끝나지 않음")
	}
}
