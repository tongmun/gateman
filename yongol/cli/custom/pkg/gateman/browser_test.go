package gateman

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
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
		{"tongctl 경로의 브라우저 요청", "GET", "/ws", nil, http.StatusBadRequest},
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

// 아래 tongctl 시험의 실패 메시지에는 헤더나 키를 싣지 않고 사례 이름, 상태, 횟수만 남긴다.
const tongctlTestScheme = "Bearer tmk1_"

// tongctlTestKey는 같은 바이트 32개로 만든 합성 키다.
func tongctlTestKey(fill byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

// tongctlTestHexKey는 같은 바이트 32개를 소문자 16진수로 적은 합성 키다.
func tongctlTestHexKey(fill byte) string {
	return hex.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

// tongctlTestRequest는 tongctl이 보내는 핸드셰이크다. Origin과 Cookie가 없다.
func tongctlTestRequest(method, target, authorization string) *http.Request {
	r := browserTestRequest(method, target)
	r.Header.Del("Origin")
	r.Header.Del("Cookie")
	r.Header.Set("Authorization", authorization)
	return r
}

func TestServeProxyTongctlSocket(t *testing.T) {
	t.Run("43자 키", func(t *testing.T) { tongctlTestSocket(t, tongctlTestKey(0), browserTestSend) })
	t.Run("64자 키", func(t *testing.T) { tongctlTestSocket(t, tongctlTestHexKey(0xa1), browserTestSend) })
	// 중계 계층은 Tangdown을 해석하지 않는다. 마스크를 포함한 등록 프레임의 바이트를 대조한다.
	for name, optional := range map[string]string{
		"기존 등록":    "",
		"선택 규칙 해제": `,"subscription_rules":[]`,
		"선택 규칙 전달": `,"subscription_rules":[{"topic":"synthetic.event","tangdown":"# 합성 중계 시험\n"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			payload := []byte(`{"type":"register","version":1,"instance":"sample","publish":[],"subscribe":["synthetic.event"]` + optional + "}")
			frame := []byte{0x81, byte(len(payload)) | 0x80}
			if len(payload) > 125 {
				frame = []byte{0x81, 0xfe, byte(len(payload) >> 8), byte(len(payload))}
			}
			mask := [4]byte{1, 2, 3, 4}
			frame = append(frame, mask[:]...)
			for i, v := range payload {
				frame = append(frame, v^mask[i%4])
			}
			tongctlTestSocket(t, tongctlTestKey(0), string(frame))
		})
	}
}

// tongctlTestSocket은 key로 연 WebSocket이 양방향으로 중계되고 키가 집계와 로그에 남지 않는지 본다.
func tongctlTestSocket(t *testing.T, key, send string) {
	t.Helper()
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)

	seen, received := make(chan *http.Request, 1), make(chan string, 1)
	h, e := injectionProxyHandler(t, serveModeTongmun, observeTestContract(t, observeTestTongmun), func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Clone(r.Context())
		conn, stream, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(relayTestWait))
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
			"Sec-WebSocket-Accept: "+browserTestAccept+"\r\n\r\n"+browserTestPush)
		frame := make([]byte, len(send))
		io.ReadFull(stream, frame)
		received <- string(frame)
		io.WriteString(conn, browserTestReply)
	})
	address, pool, stop := entryTestStart(t, h)
	conn := entryTestDial(t, address, pool)
	conn.SetDeadline(time.Now().Add(relayTestWait))

	r := tongctlTestRequest(http.MethodGet, "/ws", tongctlTestScheme+key)
	r.Header.Set("X-Tongmun-User", "forged")
	if err := r.Write(conn); err != nil {
		t.Fatal("요청을 보내지 못함")
	}
	stream := bufio.NewReader(conn)
	response, err := http.ReadResponse(stream, r)
	if err != nil {
		t.Fatal("응답을 받지 못함")
	}
	if response.StatusCode != http.StatusSwitchingProtocols || response.Header.Get("Sec-WebSocket-Accept") != browserTestAccept {
		t.Fatalf("업그레이드 실패: %d", response.StatusCode)
	}
	push := make([]byte, len(browserTestPush))
	if _, err := io.ReadFull(stream, push); err != nil || string(push) != browserTestPush {
		t.Fatal("원본이 먼저 보낸 프레임이 다름")
	}
	if _, err := io.WriteString(conn, send); err != nil {
		t.Fatal("프레임을 보내지 못함")
	}
	reply := make([]byte, len(browserTestReply))
	if _, err := io.ReadFull(stream, reply); err != nil || string(reply) != browserTestReply {
		t.Fatal("원본이 답한 프레임이 다름")
	}
	if <-received != send {
		t.Error("원본이 받은 프레임이 다름")
	}
	stop()

	up := <-seen
	if up.Method != http.MethodGet || up.RequestURI != "/ws" || up.Host != proxyTestHost {
		t.Error("원본이 받은 메서드, 경로, Host가 다름")
	}
	if got := up.Header.Values("Authorization"); len(got) != 1 || got[0] != tongctlTestScheme+key {
		t.Error("원본이 받은 인증 헤더가 다름")
	}
	for _, name := range []string{"Origin", "Cookie", "X-Tongmun-User"} {
		if len(up.Header.Values(name)) != 0 {
			t.Errorf("원본에 %s가 도착함", name)
		}
	}

	var totals bytes.Buffer
	e.writeTotals(&totals)
	if strings.Contains(totals.String(), key) {
		t.Error("집계에 키가 남음")
	}
	if logs.Len() != 0 {
		t.Errorf("표준 로그에 %d바이트가 남음", logs.Len())
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.observed != 1 || e.injection.inspected != 1 || e.injection.blocked != 0 {
		t.Errorf("관찰 %d, 검사 %d, 거절 %d", e.observed, e.injection.inspected, e.injection.blocked)
	}
}

// 형식이 맞는 키의 인증은 통문이 하므로, 통문의 401이 헤더와 본문까지 그대로 와야 한다.
func TestTongctlSocketUpstreamRefusal(t *testing.T) {
	const challenge, answer = "Bearer realm=\"synthetic\"", "synthetic-refusal"
	seen := make(chan []string, 1)
	refuse := func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Values("Authorization")
		w.Header().Set("WWW-Authenticate", challenge)
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, answer)
	}
	served, _ := injectionProxyHandler(t, serveModeTongmun, observeTestContract(t, observeTestTongmun), refuse)
	origin, roots := proxyTestUpstream(t, refuse)
	keys := []string{tongctlTestKey(0), tongctlTestHexKey(0xa1)}
	meta := make(chan *http.Request, len(keys))
	observed := browserTestHandler(t, origin, roots, func(r *http.Request) { meta <- r })

	for _, c := range []struct {
		name string
		h    http.Handler
		key  string
	}{
		{"serveProxy", served, keys[0]},
		{"serveProxy의 URL용 문자", served, tongctlTestKey(0xff)}, // 키에 밑줄이 들어간다.
		{"serveProxy의 64자 키", served, keys[1]},
		{"serveProxy의 숫자뿐인 64자 키", served, tongctlTestHexKey(0)},
		{"serveProxy의 문자뿐인 64자 키", served, tongctlTestHexKey(0xff)},
		{"관측", observed, keys[0]},
		{"64자 키 관측", observed, keys[1]},
	} {
		t.Run(c.name, func(t *testing.T) {
			key := c.key
			w := httptest.NewRecorder()
			c.h.ServeHTTP(w, tongctlTestRequest(http.MethodGet, "/ws", tongctlTestScheme+key))
			if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != challenge || w.Body.String() != answer {
				t.Errorf("통문의 거절이 바뀜: 상태 %d, 본문 %d바이트", w.Code, w.Body.Len())
			}
			select {
			case got := <-seen:
				if len(got) != 1 || got[0] != tongctlTestScheme+key {
					t.Error("원본이 받은 인증 헤더가 다름")
				}
			default:
				t.Error("요청이 원본에 도착하지 않음")
			}
		})
	}

	for _, key := range keys {
		select {
		case r := <-meta:
			if len(r.Header.Values("Authorization")) != 0 {
				t.Error("관측에 Authorization이 남음")
			}
			for name, values := range r.Header {
				if strings.Contains(strings.Join(values, "\n"), key) {
					t.Errorf("관측의 %s에 키가 남음", name)
				}
			}
			if strings.Contains(r.URL.String(), key) {
				t.Error("관측의 URL에 키가 남음")
			}
		default:
			t.Error("관측이 도착하지 않음")
		}
	}
}

func TestServeProxyRefusesTongctlSocket(t *testing.T) {
	var reached atomic.Int32
	h, e := injectionProxyHandler(t, serveModeTongmun, mustContract(t), func(http.ResponseWriter, *http.Request) { reached.Add(1) })
	set := func(name string, values ...string) func(*http.Request) {
		return func(r *http.Request) { r.Header[http.CanonicalHeaderKey(name)] = values }
	}
	drop := func(name string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Del(name) }
	}
	const (
		path   = "/ws"
		own    = "https://" + proxyTestHost
		bad    = http.StatusBadRequest
		denied = http.StatusUnauthorized
	)
	key := tongctlTestKey(0)
	valid := tongctlTestScheme + key
	hexKey := tongctlTestHexKey(0xa1)
	validHex := tongctlTestScheme + hexKey
	standard := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 32)) // 빗금이 들어간다.
	for _, c := range []struct {
		name, method, target string
		change               func(*http.Request)
		status               int
	}{
		{"쿼리", "GET", "/ws?a=b", nil, bad},
		{"빈 쿼리", "GET", "/ws?", nil, bad},
		{"인코딩", "GET", "/%77s", nil, bad},
		{"인코딩한 빗금", "GET", "/ws%2F", nil, bad},
		{"끝 빗금", "GET", "/ws/", nil, bad},
		{"겹친 빗금", "GET", "//ws", nil, bad},
		{"점 경로", "GET", "/./ws", nil, bad},
		{"대문자 경로", "GET", "/WS", nil, bad},
		{"다른 경로", "GET", "/", nil, bad},

		{"같은 Origin", "GET", path, set("Origin", own), bad},
		{"다른 Origin", "GET", path, set("Origin", "https://other.test"), bad},
		{"Origin null", "GET", path, set("Origin", "null"), bad},
		{"빈 Origin", "GET", path, set("Origin", ""), bad},
		{"Origin 둘", "GET", path, set("Origin", own, own), bad},
		{"Cookie", "GET", path, set("Cookie", browserTestCookie), bad},
		{"빈 Cookie", "GET", path, set("Cookie", ""), bad},

		{"인증 없음", "GET", path, drop("Authorization"), denied},
		{"빈 인증", "GET", path, set("Authorization", ""), denied},
		{"인증 두 줄", "GET", path, set("Authorization", valid, valid), denied},
		{"둘째 줄이 빈 인증", "GET", path, set("Authorization", valid, ""), denied},
		{"한 줄에 인증 둘", "GET", path, set("Authorization", valid+", "+valid), denied},
		{"다른 방식", "GET", path, set("Authorization", "Basic tmk1_"+key), denied},
		{"소문자 방식", "GET", path, set("Authorization", "bearer tmk1_"+key), denied},
		{"방식 없음", "GET", path, set("Authorization", "tmk1_"+key), denied},
		{"공백 둘", "GET", path, set("Authorization", "Bearer  tmk1_"+key), denied},
		{"앞 공백", "GET", path, set("Authorization", " "+valid), denied},
		{"뒤 공백", "GET", path, set("Authorization", valid+" "), denied},
		{"접두사 없음", "GET", path, set("Authorization", "Bearer "+key), denied},
		{"다른 접두사", "GET", path, set("Authorization", "Bearer tmk2_"+key), denied},
		{"대문자 접두사", "GET", path, set("Authorization", "Bearer TMK1_"+key), denied},
		{"빈 키", "GET", path, set("Authorization", tongctlTestScheme), denied},
		{"42자 키", "GET", path, set("Authorization", valid[:len(valid)-1]), denied},
		{"44자 키", "GET", path, set("Authorization", valid+"A"), denied},
		{"채움 문자", "GET", path, set("Authorization", valid+"="), denied},
		{"표준 base64 문자", "GET", path, set("Authorization", tongctlTestScheme+standard), denied},
		{"남는 비트", "GET", path, set("Authorization", valid[:len(valid)-1]+"B"), denied},
		{"키 뒤 줄바꿈", "GET", path, set("Authorization", valid+"\n"), denied}, // base64 해독기는 줄바꿈을 건너뛴다.

		{"대문자 16진수", "GET", path, set("Authorization", tongctlTestScheme+strings.ToUpper(hexKey)), denied},
		{"대문자가 하나 섞인 16진수", "GET", path, set("Authorization", tongctlTestScheme+"A"+hexKey[1:]), denied},
		{"63자 16진수", "GET", path, set("Authorization", validHex[:len(validHex)-1]), denied},
		{"65자 16진수", "GET", path, set("Authorization", validHex+"a"), denied},
		{"16진수가 아닌 첫 문자", "GET", path, set("Authorization", tongctlTestScheme+"g"+hexKey[1:]), denied},
		{"16진수가 아닌 중간 문자", "GET", path, set("Authorization", tongctlTestScheme+hexKey[:32]+"g"+hexKey[33:]), denied},
		{"16진수가 아닌 끝 문자", "GET", path, set("Authorization", validHex[:len(validHex)-1]+"g"), denied},
		{"줄바꿈으로 64자를 채움", "GET", path, set("Authorization", validHex[:len(validHex)-1]+"\n"), denied},
		{"64자 키 뒤 줄바꿈", "GET", path, set("Authorization", validHex+"\n"), denied},
		{"64자 키 두 줄", "GET", path, set("Authorization", validHex, validHex), denied},

		{"다른 Host", "GET", path, func(r *http.Request) { r.Host = "other.test" }, http.StatusMisdirectedRequest},
		{"순환", "GET", path, set("Via", "1.1 "+proxyTestHost), http.StatusLoopDetected},
		{"인증 숨김", "GET", path, set("Connection", "Upgrade, Authorization"), bad},
		{"close", "GET", path, set("Connection", "Upgrade, close"), bad},
		{"Connection 없음", "GET", path, drop("Connection"), bad},
		{"Upgrade 없음", "GET", path, drop("Upgrade"), bad},
		{"다른 프로토콜", "GET", path, set("Upgrade", "h2c"), bad},
		{"프로토콜 둘", "GET", path, set("Upgrade", "websocket", "websocket"), bad},
		{"버전", "GET", path, set("Sec-WebSocket-Version", "8"), bad},
		{"버전 없음", "GET", path, drop("Sec-WebSocket-Version"), bad},
		{"짧은 WebSocket 키", "GET", path, set("Sec-WebSocket-Key", "c2hvcnQ="), bad},
		{"WebSocket 키 둘", "GET", path, set("Sec-WebSocket-Key", browserTestKey, browserTestKey), bad},
		{"POST", "POST", path, nil, bad},
		{"HTTP/1.0", "GET", path, func(r *http.Request) { r.Proto, r.ProtoMinor = "HTTP/1.0", 0 }, bad},
		{"HTTP/2", "GET", path, func(r *http.Request) { r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0 }, bad},
		{"본문", "GET", path, func(r *http.Request) { r.ContentLength = 1 }, bad},
		{"청크 본문", "GET", path, func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }, bad},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := tongctlTestRequest(c.method, c.target, valid)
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
	if reached.Load() != 0 || e.observed != 0 || e.injection.inspected != 0 {
		t.Errorf("거절한 요청의 원본 도달 %d, 관찰 %d, 검사 %d", reached.Load(), e.observed, e.injection.inspected)
	}
}

// tongctl의 키는 통문의 /ws에서만 통한다. 업그레이드가 아닌 /ws 요청은 명세를 집행하는 통문만 거절하고,
// 독립 웹서비스는 관찰만 하고 넘긴다.
func TestServeProxySeparatesTongctlSocket(t *testing.T) {
	plain := func(r *http.Request) {
		r.Header.Del("Connection")
		r.Header.Del("Upgrade")
		r.Header.Del("Authorization")
	}
	for _, c := range []struct {
		name, mode, target string
		change             func(*http.Request)
		status             int // 204는 원본의 답이다.
	}{
		{"독립 웹서비스의 tongctl 경로", serveModeWebsite, "/ws", nil, http.StatusBadRequest},
		{"독립 웹서비스의 브라우저 경로", serveModeWebsite, "/ws/tongmun", nil, http.StatusBadRequest},
		{"통문의 브라우저 경로에 키만 보냄", serveModeTongmun, "/ws/tongmun", nil, http.StatusForbidden},
		{"독립 웹서비스의 일반 요청", serveModeWebsite, "/ws", plain, http.StatusNoContent},
		{"통문의 일반 요청", serveModeTongmun, "/ws", plain, http.StatusBadRequest},
	} {
		t.Run(c.name, func(t *testing.T) {
			var reached atomic.Int32
			h, e := injectionProxyHandler(t, c.mode, observeTestContract(t, observeTestTongmun), func(w http.ResponseWriter, _ *http.Request) {
				reached.Add(1)
				w.WriteHeader(http.StatusNoContent)
			})
			r := tongctlTestRequest(http.MethodGet, c.target, tongctlTestScheme+tongctlTestKey(0))
			if c.change != nil {
				c.change(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var forwarded int32
			if c.status == http.StatusNoContent {
				forwarded = 1
			}
			if w.Code != c.status || reached.Load() != forwarded || e.observed != uint64(forwarded) {
				t.Errorf("상태 %d, 원본 도달 %d, 관찰 %d, want %d, %d", w.Code, reached.Load(), e.observed, c.status, forwarded)
			}
		})
	}
}
