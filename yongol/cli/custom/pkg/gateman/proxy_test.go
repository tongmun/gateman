package gateman

import (
	"bytes"
	"context"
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

const proxyTestHost = "gate.test"

// proxyTestUpstream은 127.0.0.1의 빈 포트에서 합성 인증서로 TLS 서버를 연다.
func proxyTestUpstream(t *testing.T, h http.HandlerFunc) (*url.URL, *x509.CertPool) {
	t.Helper()
	server := httptest.NewUnstartedServer(h)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return origin, roots
}

func proxyTestHandler(t *testing.T, origin *url.URL, roots *x509.CertPool, observe func(*http.Request)) http.Handler {
	t.Helper()
	h, err := reverseProxy(proxyTestHost, origin, roots, observe)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func proxyTestFront(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	front := httptest.NewTLSServer(h)
	t.Cleanup(front.Close)
	return front
}

func TestReverseProxyForwards(t *testing.T) {
	const query = "q=a;b&access_token=synthetic&to%6ben=synthetic&bad=%zz"
	trusted := []string{
		"X-Tongmun-User", "X_Tongmun_User", "Forwarded", "X-Forwarded-For", "X-Forwarded-Client-Cert",
		"X_Forwarded_Host", "X-Real-Ip", "X-Original-Url", "X-User-Id", "X-Auth-Request-Email",
		"X-Remote-User", "Client-Cert", "X-Ssl-Client-Verify",
		"CloudFront-Viewer-Address", "CloudFront_Viewer_Country",
		"X-GateMan-Viewer-IP", "X_GateMan_Viewer_IP", "x-gateman_viewer-ip", "X-GATEMAN-PROOF",
	}
	var seen, meta *http.Request
	var body string
	origin, roots := proxyTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		body, seen = string(data), r
		w.Header().Set("Location", "https://other.test/")
		w.WriteHeader(http.StatusFound)
	})
	h := proxyTestHandler(t, origin, roots, func(r *http.Request) { meta = r })
	origin.Host = "127.0.0.1:1" // 만든 뒤 바꿔도 대상은 그대로여야 한다.
	front := proxyTestFront(t, h)

	r, err := http.NewRequest(http.MethodPost, front.URL+"/a%2Fb?"+query, io.MultiReader(strings.NewReader("synthetic-body")))
	if err != nil {
		t.Fatal(err)
	}
	r.Host = proxyTestHost
	for _, name := range trusted {
		r.Header[name] = []string{"forged"}
	}
	r.Header.Set("Authorization", "Bearer synthetic")
	r.Header.Set("Cookie", "id=synthetic")
	r.Header.Set("X-Api-Key", "synthetic")
	r.Header.Set("X-Plain", "plain")
	r.Trailer = http.Header{"X-Tongmun-User": {"forged"}}
	response, err := front.Client().Transport.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()

	if response.StatusCode != http.StatusFound || response.Header.Get("Location") != "https://other.test/" {
		t.Fatalf("응답이 바뀜: %d", response.StatusCode)
	}
	if seen == nil || meta == nil {
		t.Fatal("요청이나 관측이 도착하지 않음")
	}
	if seen.RequestURI != "/a%2Fb?"+query || seen.Host != proxyTestHost || body != "synthetic-body" {
		t.Errorf("요청이 바뀜: %q %q %q", seen.RequestURI, seen.Host, body)
	}
	if len(seen.Trailer) != 0 {
		t.Errorf("trailer가 전달됨: %v", seen.Trailer)
	}
	for _, name := range trusted {
		name = http.CanonicalHeaderKey(name) // 서버가 읽은 이름과 맞춘다.
		if _, ok := seen.Header[name]; ok {
			t.Errorf("업스트림에 %s가 남음", name)
		}
		if _, ok := meta.Header[name]; ok {
			t.Errorf("관측에 %s가 남음", name)
		}
	}
	for name, want := range map[string]string{
		"Authorization": "Bearer synthetic", "Cookie": "id=synthetic", "X-Api-Key": "synthetic",
		"X-Plain": "plain", "Via": "1.1 " + proxyTestHost,
	} {
		if got := seen.Header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	for _, name := range []string{"Authorization", "Cookie", "X-Api-Key"} {
		if _, ok := meta.Header[name]; ok {
			t.Errorf("관측에 %s가 남음", name)
		}
	}
	if meta.Method != http.MethodPost || meta.URL.EscapedPath() != "/a%2Fb" || meta.URL.RawQuery != "bad=%zz" ||
		meta.Header.Get("X-Plain") != "plain" || meta.Host != proxyTestHost || meta.Body != http.NoBody || meta.TLS != nil {
		t.Errorf("관측 메타가 다름: %s %s", meta.Method, meta.URL)
	}
}

func TestReverseProxyRefuses(t *testing.T) {
	var reached atomic.Int32
	origin, roots := proxyTestUpstream(t, func(http.ResponseWriter, *http.Request) { reached.Add(1) })
	h := proxyTestHandler(t, origin, roots, func(*http.Request) { reached.Add(1) })
	for _, c := range []struct {
		name, method, target, host string
		header                     http.Header
		status                     int
	}{
		{"다른 Host", "GET", "/", "other.test", nil, http.StatusMisdirectedRequest},
		{"업스트림 Host", "GET", "/", origin.Host, nil, http.StatusMisdirectedRequest},
		{"Host 대소문자", "GET", "/", "Gate.test", nil, http.StatusMisdirectedRequest},
		{"Host 포트", "GET", "/", proxyTestHost + ":443", nil, http.StatusMisdirectedRequest},
		{"CONNECT", "CONNECT", "gate.test:443", proxyTestHost, nil, http.StatusMethodNotAllowed},
		{"absolute URI", "GET", "https://gate.test/", proxyTestHost, nil, http.StatusBadRequest},
		{"별표 대상", "OPTIONS", "*", proxyTestHost, nil, http.StatusBadRequest},
		{"Upgrade", "GET", "/", proxyTestHost, http.Header{"Upgrade": {"websocket"}}, http.StatusBadRequest},
		{"Connection", "GET", "/", proxyTestHost, http.Header{"Connection": {"keep-alive, Upgrade"}}, http.StatusBadRequest},
		{"순환", "GET", "/", proxyTestHost, http.Header{"Via": {"1.1 a.test, 1.1 gate.test"}}, http.StatusLoopDetected},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(c.method, c.target, nil)
			r.Host = c.host
			for name, values := range c.header {
				r.Header[name] = values
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != c.status || w.Body.Len() != 0 {
				t.Errorf("상태 %d, 본문 %d바이트, want %d", w.Code, w.Body.Len(), c.status)
			}
		})
	}
	if reached.Load() != 0 {
		t.Error("거절한 요청이 업스트림이나 관측에 도착함")
	}
}

func TestReverseProxyStreams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	first, release := make(chan struct{}), make(chan struct{})
	origin, roots := proxyTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadFull(r.Body, make([]byte, 3)); err != nil {
			return
		}
		close(first)
		rest, _ := io.ReadAll(r.Body)
		io.WriteString(w, "head"+string(rest))
		w.(http.Flusher).Flush()
		select {
		case <-release:
			io.WriteString(w, "tail")
		case <-ctx.Done():
		}
	})
	front := proxyTestFront(t, proxyTestHandler(t, origin, roots, func(*http.Request) {}))

	reader, writer := io.Pipe()
	go func() {
		io.WriteString(writer, "one")
		select {
		case <-first: // 업로드가 끝나기 전에 첫 조각이 도착해야 한다.
			io.WriteString(writer, "two")
			writer.Close()
		case <-ctx.Done():
			writer.CloseWithError(ctx.Err())
		}
	}()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, front.URL+"/", reader)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = proxyTestHost
	response, err := front.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	head := make([]byte, len("headtwo"))
	if _, err := io.ReadFull(response.Body, head); err != nil || string(head) != "headtwo" {
		t.Fatalf("첫 응답 조각 %q: %v", head, err)
	}
	close(release)
	if tail, err := io.ReadAll(response.Body); err != nil || string(tail) != "tail" {
		t.Fatalf("마지막 응답 조각 %q: %v", tail, err)
	}
}

func TestReverseProxyHidesFailures(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)

	var reached atomic.Int32
	origin, roots := proxyTestUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "synthetic-secret")
		w.WriteHeader(http.StatusSwitchingProtocols)
	})
	for _, c := range []struct {
		name  string
		roots *x509.CertPool
		want  int32
	}{
		{"신뢰하지 않는 인증서", x509.NewCertPool(), 0},
		{"업스트림의 프로토콜 전환", roots, 1},
	} {
		reached.Store(0)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/?token=synthetic-secret", nil)
		r.Host = proxyTestHost
		proxyTestHandler(t, origin, c.roots, func(*http.Request) {}).ServeHTTP(w, r)
		if w.Code != http.StatusBadGateway || w.Body.Len() != 0 || len(w.Header()) != 0 {
			t.Errorf("%s: 상태 %d, 헤더 %v, 본문 %q", c.name, w.Code, w.Header(), w.Body)
		}
		if reached.Load() != c.want {
			t.Errorf("%s: 업스트림 도달 %d, want %d", c.name, reached.Load(), c.want)
		}
	}
	if logs.Len() != 0 {
		t.Errorf("표준 로그에 %d바이트가 남음", logs.Len())
	}
}

func TestReverseProxyRejectsConfig(t *testing.T) {
	roots, observe := x509.NewCertPool(), func(*http.Request) {}
	for _, raw := range []string{
		"http://up.test", "https://", "https://user@up.test", "https://up.test/base", "https://up.test?q=1",
		"https://up.test?", "https://up.test#f", "https:up.test", "https://GATE.test:443",
	} {
		origin, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if h, err := reverseProxy(proxyTestHost, origin, roots, observe); err != errProxyConfig || h != nil {
			t.Errorf("%s: 거절하지 않음", raw)
		}
	}
	origin := &url.URL{Scheme: "https", Host: "up.test"}
	for name, build := range map[string]func() (http.Handler, error){
		"빈 host":  func() (http.Handler, error) { return reverseProxy("", origin, roots, observe) },
		"빈 대상":    func() (http.Handler, error) { return reverseProxy(proxyTestHost, nil, roots, observe) },
		"빈 roots": func() (http.Handler, error) { return reverseProxy(proxyTestHost, origin, nil, observe) },
		"빈 관측 함수": func() (http.Handler, error) { return reverseProxy(proxyTestHost, origin, roots, nil) },
	} {
		if h, err := build(); err != errProxyConfig || h != nil {
			t.Errorf("%s: 거절하지 않음", name)
		}
	}
}
