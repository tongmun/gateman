package gateman

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	serveTestHost    = "site.example.invalid"
	serveTestWebsite = `{"mode":"website","host":"site.example.invalid","upstream":"https://site.site.svc:8443","policy":"website"}`
	serveTestTongmun = `{"mode":"tongmun","host":"jw.tongmun.com","upstream":"https://tongmun-https.tongmun.svc:8444","policy":"tongmun"}`
)

func TestParseServeConfig(t *testing.T) {
	for _, text := range []string{
		serveTestWebsite, serveTestTongmun,
		strings.Replace(serveTestWebsite, "site.site.svc:8443", "web.other-1.svc:65535", 1),
	} {
		if _, err := parseServeConfig([]byte(text)); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}

	for _, c := range []struct{ name, base, old, new string }{
		{"빈 파일", serveTestWebsite, serveTestWebsite, ""},
		{"배열", serveTestWebsite, serveTestWebsite, "[]"},
		{"뒤따르는 값", serveTestWebsite, "}", "} {}"},
		{"추가 키", serveTestWebsite, "{", `{"extra":"a",`},
		{"중복 키", serveTestWebsite, "{", `{"mode":"website",`},
		{"키 대소문자", serveTestWebsite, `"mode"`, `"Mode"`},
		{"키 누락", serveTestWebsite, `,"policy":"website"`, ""},
		{"자료형", serveTestWebsite, `"policy":"website"`, `"policy":1`},
		{"null", serveTestWebsite, `"policy":"website"`, `"policy":null`},
		{"모르는 모드", serveTestWebsite, `website`, `other`},
		{"정책 불일치", serveTestWebsite, `"policy":"website"`, `"policy":"tongmun"`},
		{"정책 경로", serveTestWebsite, `"policy":"website"`, `"policy":"../website"`},
		{"호스트 포트", serveTestWebsite, serveTestHost, serveTestHost + ":443"},
		{"호스트 대문자", serveTestWebsite, serveTestHost, "Site.example.invalid"},
		{"호스트 끝점", serveTestWebsite, serveTestHost, serveTestHost + "."},
		{"호스트 한 조각", serveTestWebsite, serveTestHost, "site"},
		{"호스트 IP", serveTestWebsite, serveTestHost, "127.0.0.1"},
		{"내부 호스트", serveTestWebsite, serveTestHost, "site.site.svc"},
		{"클러스터 호스트", serveTestWebsite, serveTestHost, "site.site.svc.cluster.local"},
		{"웹사이트에 통문 호스트", serveTestWebsite, serveTestHost, serveTongmunHost},
		{"http", serveTestWebsite, "https://", "http://"},
		{"외부 URL", serveTestWebsite, "site.site.svc:8443", "example.invalid:443"},
		{"자기 호스트", serveTestWebsite, "site.site.svc:8443", serveTestHost + ":443"},
		{"루프백", serveTestWebsite, "site.site.svc:8443", "127.0.0.1:8444"},
		{"gateman 네임스페이스", serveTestWebsite, "site.site.svc", "site.gateman.svc"},
		{"통문 네임스페이스", serveTestWebsite, "site.site.svc", "tongmun-https.tongmun.svc"},
		{"긴 서비스 이름", serveTestWebsite, "site.site.svc", "site.site.svc.cluster.local"},
		{"네임스페이스 없음", serveTestWebsite, "site.site.svc", "site.svc"},
		{"포트 없음", serveTestWebsite, ".svc:8443", ".svc"},
		{"포트 0", serveTestWebsite, ":8443", ":0"},
		{"포트 초과", serveTestWebsite, ":8443", ":65536"},
		{"경로", serveTestWebsite, ":8443", ":8443/"},
		{"쿼리", serveTestWebsite, ":8443", ":8443?a=b"},
		{"사용자 정보", serveTestWebsite, "https://", "https://a@"},
		{"통문의 다른 호스트", serveTestTongmun, serveTongmunHost, serveTestHost},
		{"통문의 다른 대상", serveTestTongmun, "tongmun-https.tongmun.svc:8444", "site.site.svc:8443"},
	} {
		t.Run(c.name, func(t *testing.T) {
			// 모드를 바꿀 때 정책도 함께 바뀌도록 모두 바꾼다.
			text := strings.ReplaceAll(c.base, c.old, c.new)
			if text == c.base {
				t.Fatal("시험 설정이 바뀌지 않았다")
			}
			if got, err := parseServeConfig([]byte(text)); err != errServeConfig || got != (serveConfig{}) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// serveTestPair는 자체 서명한 합성 인증서와 키를 PEM으로 만든다.
func serveTestPair(t *testing.T, host string, usage x509.ExtKeyUsage, expires time.Duration) (cert, key string) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic"}, DNSNames: []string{host},
		NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(expires),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: secret}))
}

func TestLoadServe(t *testing.T) {
	const server, hour = x509.ExtKeyUsageServerAuth, time.Hour
	siteCert, siteKey := serveTestPair(t, serveTestHost, server, hour)
	tongmunCert, tongmunKey := serveTestPair(t, serveTongmunHost, server, hour)
	otherCert, otherKey := serveTestPair(t, "other.example.invalid", server, hour)
	oldCert, oldKey := serveTestPair(t, serveTestHost, server, -hour)
	clientCert, clientKey := serveTestPair(t, serveTestHost, x509.ExtKeyUsageClientAuth, hour)

	website := map[string]string{
		"entry.json": serveTestWebsite, "website.yaml": contractSpec,
		"tls.crt": siteCert, "tls.key": siteKey, "ca.crt": siteCert,
	}
	for _, c := range []struct {
		name   string
		change map[string]string // 빈 값이면 파일을 만들지 않는다.
		relay  string
		want   error
	}{
		{"웹사이트", nil, "", nil},
		{"통문", map[string]string{"entry.json": serveTestTongmun, "tongmun.yaml": contractSpec + observeTestTongmun,
			"tls.crt": tongmunCert, "tls.key": tongmunKey}, serveTongmunRelay, nil},
		{"설정 없음", map[string]string{"entry.json": ""}, "", errServeConfig},
		{"설정 오류", map[string]string{"entry.json": "synthetic-secret"}, "", errServeConfig},
		{"정책 없음", map[string]string{"website.yaml": ""}, "", errServePolicy},
		{"다른 모드의 정책만 있음", map[string]string{"website.yaml": "", "tongmun.yaml": contractSpec}, "", errServePolicy},
		{"정책 오류", map[string]string{"website.yaml": "synthetic: ["}, "", errContractDocument},
		{"인증서 없음", map[string]string{"tls.crt": ""}, "", errServeTLS},
		{"키 없음", map[string]string{"tls.key": ""}, "", errServeTLS},
		{"키 불일치", map[string]string{"tls.key": otherKey}, "", errServeTLS},
		{"다른 호스트의 인증서", map[string]string{"tls.crt": otherCert, "tls.key": otherKey}, "", errServeTLS},
		{"만료된 인증서", map[string]string{"tls.crt": oldCert, "tls.key": oldKey}, "", errServeTLS},
		{"클라이언트용 인증서", map[string]string{"tls.crt": clientCert, "tls.key": clientKey}, "", errServeTLS},
		{"신뢰 루트 없음", map[string]string{"ca.crt": ""}, "", errServeTLS},
		{"신뢰 루트 오류", map[string]string{"ca.crt": "synthetic"}, "", errServeTLS},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, files := range []map[string]string{website, c.change} {
				for name, text := range files {
					if changed, ok := c.change[name]; ok {
						text = changed
					}
					if text == "" {
						continue
					}
					if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			e, err := loadServe(dir, dir)
			if err != c.want {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if c.want != nil {
				return
			}
			if e.handler == nil || e.relay != c.relay {
				t.Errorf("relay = %q, want %q", e.relay, c.relay)
			}

			// 핸들러의 관찰이 보관한 observer에 쌓여야 한다. 이미 취소한 요청이라 네트워크에 닿지 않는다.
			if e.observer == nil {
				t.Fatal("observer가 연결되지 않음")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			r := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
			r.Host = serveTestHost
			if c.relay != "" {
				r.Host = serveTongmunHost
			}
			e.handler.ServeHTTP(httptest.NewRecorder(), r)
			e.observer.mu.Lock()
			defer e.observer.mu.Unlock()
			var observed uint64
			for _, count := range e.observer.issues {
				observed += count
			}
			if observed != 1 {
				t.Errorf("관찰 %d, want 1", observed)
			}
		})
	}
}

func TestServeProxyMode(t *testing.T) {
	for _, c := range []struct {
		text, observe string // 통문은 명세를 집행하므로 정적 경로를 선언한다.
		status        int    // Origin 없는 알림 WebSocket에 대한 답
	}{
		{serveTestWebsite, "", http.StatusBadRequest},
		{serveTestTongmun, observeTestTongmun, http.StatusForbidden},
	} {
		config, err := parseServeConfig([]byte(c.text))
		if err != nil {
			t.Fatal(err)
		}
		e := newEntryObserver(observeTestContract(t, c.observe))
		h, err := serveProxy(config, x509.NewCertPool(), e)
		if err != nil {
			t.Fatal(err)
		}
		r := browserTestRequest(http.MethodGet, "/ws/tongmun")
		r.Host = config.host
		r.Header.Del("Origin")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.status || e.observed != 0 {
			t.Errorf("%s: 상태 %d, 관찰 %d", config.mode, w.Code, e.observed)
		}

		// 이미 취소한 요청은 관찰까지만 거치고 네트워크에 닿지 않는다.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r = httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
		r.Host = config.host
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusBadGateway || e.observed != 1 {
			t.Errorf("%s: 상태 %d, 관찰 %d", config.mode, w.Code, e.observed)
		}
	}
}

// 파일 경로라도 매개변수 없는 application/octet-stream만 본문 자리를 면제받는다.
func TestServeFileSlotMedia(t *testing.T) {
	small, large := make(chan struct{}, 1), make(chan struct{}, 1)
	for _, c := range []struct {
		name, media string
		length      int64
		tongmun     bool
		want        chan struct{}
	}{
		{"파일", "application/octet-stream", 2, true, nil},
		{"일반 JSON", "application/json", 2, true, small},
		{"큰 JSON", "application/json", inspectBodyLimit + 1, true, large},
		{"매개변수가 있는 파일", "application/octet-stream; charset=utf-8", 2, true, small},
		{"매체 없음", "", 2, true, small},
		{"웹사이트의 파일", "application/octet-stream", 2, false, small},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPut, "/v1/files/content", strings.NewReader("{}"))
			r.ContentLength = c.length // 자리 선택은 본문을 읽지 않고 선언한 길이만 본다.
			if c.media != "" {
				r.Header.Set("Content-Type", c.media)
			}
			if !inspectFile(r) {
				t.Fatal("파일 경로 조건에 맞지 않는 시험 요청")
			}
			if got := serveBodySlots(r, c.tongmun, small, large); got != c.want {
				t.Errorf("자리 = %v, want %v (small %v, large %v)", got, c.want, small, large)
			}
		})
	}
}

// serveTestListener는 네트워크 없이 닫힐 때까지 기다리거나 바로 실패하는 리스너다.
type serveTestListener struct {
	fail   error
	closed chan struct{}
	once   sync.Once
}

func (l *serveTestListener) Accept() (net.Conn, error) {
	if l.fail != nil {
		return nil, l.fail
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *serveTestListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *serveTestListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestServedEntryRun(t *testing.T) {
	_, cert, _ := relayTestCerts(t)
	broken := errors.New("synthetic")
	const https, raw = serveHTTPSAddress, serveRelayAddress
	for _, c := range []struct {
		name, relay string
		refuse      string // 열기에 실패할 주소
		broken      string // 연결 수락에 실패할 주소
		opened      []string
		ok          bool
		want        error
	}{
		{"웹사이트 취소", "", "", "", []string{https}, true, nil},
		{"통문 취소", serveTongmunRelay, "", "", []string{https, raw}, true, nil},
		{"HTTPS 열기 실패", serveTongmunRelay, https, "", nil, false, errServeListen},
		{"원문 전달 열기 실패", serveTongmunRelay, raw, "", []string{https}, false, errServeListen},
		{"HTTPS 중단", serveTongmunRelay, "", https, []string{https, raw}, false, errEntryServe},
		{"원문 전달 중단", serveTongmunRelay, "", raw, []string{https, raw}, false, errRelayAccept},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			listeners := map[string]*serveTestListener{}
			listen := func(address string) (net.Listener, error) {
				if address == c.refuse {
					return nil, broken
				}
				l := &serveTestListener{closed: make(chan struct{})}
				if address == c.broken {
					l.fail = broken
				}
				listeners[address] = l
				return l, nil
			}
			result := make(chan error, 1)
			e := &servedEntry{cert: cert, handler: http.NotFoundHandler(), relay: c.relay}
			go func() { result <- e.run(ctx, listen) }()
			if c.ok {
				select {
				case err := <-result:
					t.Fatalf("취소 전에 끝남: %v", err)
				case <-time.After(50 * time.Millisecond):
				}
				cancel()
			}
			select {
			case err := <-result:
				if err != c.want {
					t.Fatalf("err = %v, want %v", err, c.want)
				}
			case <-time.After(relayTestWait):
				t.Fatal("끝나지 않음")
			}
			if len(listeners) != len(c.opened) {
				t.Errorf("연 리스너 %d개, want %v", len(listeners), c.opened)
			}
			for _, address := range c.opened {
				l := listeners[address]
				if l == nil {
					t.Errorf("%s를 열지 않음", address)
					continue
				}
				select {
				case <-l.closed:
				default:
					t.Errorf("%s가 닫히지 않음", address)
				}
			}
		})
	}
}
