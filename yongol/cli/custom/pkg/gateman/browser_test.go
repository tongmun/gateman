package gateman

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	browserTestCookie = "id=synthetic"
	browserTestKey    = "dGhlIHNhbXBsZSBub25jZQ==" // RFC 6455의 예시 값
	browserTestAccept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	browserTestPush   = "\x81\x04push"
	browserTestSend   = "\x81\x82\x01\x02\x03\x04ik" // 마스크한 "hi"
	browserTestReply  = "\x81\x02ok"
)

func browserTestHandler(t *testing.T, origin *url.URL, roots *x509.CertPool, observe func(*http.Request)) http.Handler {
	t.Helper()
	h, err := tongmunProxy(proxyTestHost, origin, roots, observe)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// browserTestRequest는 브라우저가 보내는 정상 핸드셰이크다.
func browserTestRequest(method, target string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.Host = proxyTestHost
	for name, value := range map[string]string{
		"Connection": "keep-alive, Upgrade", "Upgrade": "websocket", "Origin": "https://" + proxyTestHost,
		"Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": browserTestKey, "Cookie": browserTestCookie,
	} {
		r.Header.Set(name, value)
	}
	return r
}

func TestTongmunProxyBrowserSocket(t *testing.T) {
	seen, meta := make(chan *http.Request, 1), make(chan *http.Request, 1)
	received := make(chan string, 1)
	origin, roots := proxyTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Clone(r.Context())
		conn, stream, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(relayTestWait))
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
			"Sec-WebSocket-Accept: "+browserTestAccept+"\r\n\r\n"+browserTestPush)
		frame := make([]byte, len(browserTestSend))
		io.ReadFull(stream, frame)
		received <- string(frame)
		io.WriteString(conn, browserTestReply)
	})
	front := proxyTestFront(t, browserTestHandler(t, origin, roots, func(r *http.Request) { meta <- r }))

	trust := x509.NewCertPool()
	trust.AddCert(front.Certificate())
	conn, err := tls.Dial("tcp", front.Listener.Addr().String(), &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(relayTestWait))
	r := browserTestRequest(http.MethodGet, "/ws/tongmun")
	r.Header.Set("Sec-WebSocket-Protocol", "synthetic")
	r.Header.Set("X-Tongmun-User", "forged")
	if err := r.Write(conn); err != nil {
		t.Fatal(err)
	}
	stream := bufio.NewReader(conn)
	response, err := http.ReadResponse(stream, r)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols || response.Header.Get("Sec-WebSocket-Accept") != browserTestAccept {
		t.Fatalf("업그레이드 실패: %d %v", response.StatusCode, response.Header)
	}

	push := make([]byte, len(browserTestPush)) // 통문이 먼저 보낸 알림
	if _, err := io.ReadFull(stream, push); err != nil || string(push) != browserTestPush {
		t.Fatalf("알림 %q: %v", push, err)
	}
	if _, err := io.WriteString(conn, browserTestSend); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(browserTestReply))
	if _, err := io.ReadFull(stream, reply); err != nil || string(reply) != browserTestReply {
		t.Fatalf("답 %q: %v", reply, err)
	}
	if got := <-received; got != browserTestSend {
		t.Errorf("통문이 받은 프레임 %q", got)
	}

	up, observed := <-seen, <-meta
	if up.RequestURI != "/ws/tongmun" || up.Host != proxyTestHost || up.Header.Get("Origin") != "https://"+proxyTestHost ||
		up.Header.Get("Cookie") != browserTestCookie || up.Header.Get("X-Tongmun-User") != "" {
		t.Errorf("통문이 받은 요청이 다름: %q %q %v", up.RequestURI, up.Host, up.Header)
	}
	for _, name := range []string{"Cookie", "Sec-WebSocket-Key", "Sec-WebSocket-Protocol", "X-Tongmun-User"} {
		if len(observed.Header.Values(name)) != 0 {
			t.Errorf("관측에 %s가 남음", name)
		}
	}
}

func TestTongmunProxyRefusesUpgrade(t *testing.T) {
	var reached atomic.Int32
	origin, roots := proxyTestUpstream(t, func(http.ResponseWriter, *http.Request) { reached.Add(1) })
	h := browserTestHandler(t, origin, roots, func(*http.Request) { reached.Add(1) })
	set := func(name string, values ...string) func(*http.Request) {
		return func(r *http.Request) { r.Header[http.CanonicalHeaderKey(name)] = values }
	}
	const path, own = "/ws/tongmun", "https://" + proxyTestHost
	for _, c := range []struct {
		name, method, target string
		change               func(*http.Request)
		status               int
	}{
		{"Origin 없음", "GET", path, set("Origin"), http.StatusForbidden},
		{"Origin null", "GET", path, set("Origin", "null"), http.StatusForbidden},
		{"다른 Origin", "GET", path, set("Origin", "https://other.test"), http.StatusForbidden},
		{"http Origin", "GET", path, set("Origin", "http://"+proxyTestHost), http.StatusForbidden},
		{"Origin 접미사", "GET", path, set("Origin", own+".other.test"), http.StatusForbidden},
		{"Origin 둘", "GET", path, set("Origin", own, own), http.StatusForbidden},
		{"다른 Host", "GET", path, func(r *http.Request) { r.Host = "other.test" }, http.StatusMisdirectedRequest},
		{"상호 TLS 경로", "GET", "/ws", nil, http.StatusBadRequest},
		{"빈 서비스", "GET", "/ws/", nil, http.StatusBadRequest},
		{"대문자 서비스", "GET", "/ws/Tongmun", nil, http.StatusBadRequest},
		{"중간 대문자", "GET", "/ws/tongMun", nil, http.StatusBadRequest},
		{"64자 서비스", "GET", "/ws/" + strings.Repeat("a", 64), nil, http.StatusBadRequest},
		{"숫자로 시작", "GET", "/ws/1tongmun", nil, http.StatusBadRequest},
		{"하이픈으로 시작", "GET", "/ws/-tongmun", nil, http.StatusBadRequest},
		{"밑줄", "GET", "/ws/tong_mun", nil, http.StatusBadRequest},
		{"하위 경로", "GET", "/ws/tongmun/a", nil, http.StatusBadRequest},
		{"끝 빗금", "GET", "/ws/tongmun/", nil, http.StatusBadRequest},
		{"상위 경로", "GET", "/ws/..", nil, http.StatusBadRequest},
		{"인코딩", "GET", "/ws/%74ongmun", nil, http.StatusBadRequest},
		{"인코딩한 빗금", "GET", "/ws/a%2Fb", nil, http.StatusBadRequest},
		{"인코딩한 줄바꿈", "GET", "/ws/tongmun%0A", nil, http.StatusBadRequest},
		{"다른 경로", "GET", "/", nil, http.StatusBadRequest},
		{"POST", "POST", path, nil, http.StatusBadRequest},
		{"다른 프로토콜", "GET", path, set("Upgrade", "h2c"), http.StatusBadRequest},
		{"프로토콜 둘", "GET", path, set("Upgrade", "websocket, h2c"), http.StatusBadRequest},
		{"Upgrade 없음", "GET", path, set("Upgrade"), http.StatusBadRequest},
		{"Connection 없음", "GET", path, set("Connection"), http.StatusBadRequest},
		{"Origin 숨김", "GET", path, set("Connection", "Upgrade, Origin"), http.StatusBadRequest},
		{"버전", "GET", path, set("Sec-WebSocket-Version", "8"), http.StatusBadRequest},
		{"짧은 키", "GET", path, set("Sec-WebSocket-Key", "c2hvcnQ="), http.StatusBadRequest},
		{"본문", "GET", path, func(r *http.Request) { r.ContentLength = 1 }, http.StatusBadRequest},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := browserTestRequest(c.method, c.target)
			if c.change != nil {
				c.change(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != c.status || w.Body.Len() != 0 {
				t.Errorf("상태 %d, 본문 %d바이트, want %d", w.Code, w.Body.Len(), c.status)
			}
		})
	}

	w := httptest.NewRecorder()
	proxyTestHandler(t, origin, roots, func(*http.Request) { reached.Add(1) }).ServeHTTP(w, browserTestRequest("GET", path))
	if w.Code != http.StatusBadRequest {
		t.Errorf("독립 웹서비스가 업그레이드를 허용함: %d", w.Code)
	}
	if reached.Load() != 0 {
		t.Error("거절한 요청이 업스트림이나 관측에 도착함")
	}
}

func TestTongmunProxyServiceNames(t *testing.T) {
	seen := make(chan string, 1)
	origin, roots := proxyTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		seen <- r.RequestURI
		w.WriteHeader(http.StatusUnauthorized)
	})
	h := browserTestHandler(t, origin, roots, func(*http.Request) {})
	for _, name := range []string{"a", "tongmun", "front-man", "a1-2", strings.Repeat("a", 63)} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, browserTestRequest(http.MethodGet, "/ws/"+name))
		if w.Code != http.StatusUnauthorized { // 통문의 답이 그대로 와야 한다.
			t.Errorf("%s: 상태 %d", name, w.Code)
			continue
		}
		if got := <-seen; got != "/ws/"+name {
			t.Errorf("%s: 통문이 받은 경로 %q", name, got)
		}
	}
}

// TestProxyConnectionOptions는 Connection으로 다른 헤더를 지우게 하는 일반 요청을 막는지 본다.
func TestProxyConnectionOptions(t *testing.T) {
	seen := make(chan http.Header, 1)
	origin, roots := proxyTestUpstream(t, func(_ http.ResponseWriter, r *http.Request) { seen <- r.Header.Clone() })
	var observed atomic.Int32
	observe := func(*http.Request) { observed.Add(1) }
	sent := map[string]string{
		"Origin": "https://" + proxyTestHost, "Cookie": browserTestCookie, "Authorization": "Bearer synthetic",
	}
	for proxy, h := range map[string]http.Handler{
		"독립 웹서비스": proxyTestHandler(t, origin, roots, observe),
		"통문":      browserTestHandler(t, origin, roots, observe),
	} {
		for _, c := range []struct {
			name   string
			values []string
			status int
		}{
			{"없음", nil, http.StatusOK},
			{"빈 값", []string{""}, http.StatusOK},
			{"빈 항목", []string{"keep-alive, ,"}, http.StatusOK},
			{"close", []string{"close"}, http.StatusOK},
			{"대소문자", []string{"Keep-Alive"}, http.StatusOK},
			{"origin", []string{"origin"}, http.StatusBadRequest},
			{"cookie", []string{"keep-alive, Cookie"}, http.StatusBadRequest},
			{"authorization", []string{"close,authorization"}, http.StatusBadRequest},
			{"둘째 줄", []string{"keep-alive", "Cookie"}, http.StatusBadRequest},
			{"임의 헤더", []string{"X-Hop"}, http.StatusBadRequest},
		} {
			t.Run(proxy+"/"+c.name, func(t *testing.T) {
				observed.Store(0)
				r := httptest.NewRequest(http.MethodGet, "/", nil)
				r.Host = proxyTestHost
				for name, value := range sent {
					r.Header.Set(name, value)
				}
				if c.values != nil {
					r.Header["Connection"] = c.values
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != c.status || w.Body.Len() != 0 {
					t.Fatalf("상태 %d, 본문 %d바이트, want %d", w.Code, w.Body.Len(), c.status)
				}
				if c.status != http.StatusOK {
					if len(seen) != 0 || observed.Load() != 0 {
						t.Error("거절한 요청이 업스트림이나 관측에 도착함")
					}
					return
				}
				up := <-seen
				for name, want := range sent {
					if got := up.Get(name); got != want {
						t.Errorf("%s = %q, want %q", name, got, want)
					}
				}
				if observed.Load() != 1 {
					t.Errorf("관측 %d회", observed.Load())
				}
			})
		}
	}
}

func TestTongmunProxyUpstreamAnswers(t *testing.T) {
	plain := func(r *http.Request) {
		r.Header.Del("Connection")
		r.Header.Del("Upgrade")
	}
	for _, c := range []struct {
		name, upgrade string // upgrade가 비면 통문이 권한 거절로 답한다.
		change        func(*http.Request)
		status        int
	}{
		{"통문의 권한 거절", "", func(*http.Request) {}, http.StatusUnauthorized},
		{"요청하지 않은 전환", "websocket", plain, http.StatusBadGateway},
		{"다른 프로토콜로 전환", "h2c", func(*http.Request) {}, http.StatusBadGateway},
	} {
		t.Run(c.name, func(t *testing.T) {
			origin, roots := proxyTestUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
				if c.upgrade == "" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.Header().Set("Connection", "Upgrade")
				w.Header().Set("Upgrade", c.upgrade)
				w.WriteHeader(http.StatusSwitchingProtocols)
			})
			r := browserTestRequest(http.MethodGet, "/ws/tongmun")
			c.change(r)
			w := httptest.NewRecorder()
			browserTestHandler(t, origin, roots, func(*http.Request) {}).ServeHTTP(w, r)
			if w.Code != c.status {
				t.Errorf("상태 %d, want %d", w.Code, c.status)
			}
		})
	}
}

func TestProxyRequiresTLS13(t *testing.T) {
	var reached atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]http.Handler{
		"독립 웹서비스": proxyTestHandler(t, origin, roots, func(*http.Request) {}),
		"통문":      browserTestHandler(t, origin, roots, func(*http.Request) {}),
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Host = proxyTestHost
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusBadGateway {
			t.Errorf("%s: 상태 %d", name, w.Code)
		}
	}
	if reached.Load() != 0 {
		t.Error("TLS 1.2 업스트림에 요청이 도착함")
	}
}
