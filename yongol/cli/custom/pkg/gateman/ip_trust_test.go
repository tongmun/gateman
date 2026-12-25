package gateman

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// 주소는 모두 비교용 합성 값이며 접속하지 않는다. 실패 메시지에는 주소, 인증서, 원래 오류를 넣지 않는다.
const (
	ipTrustTestV4     = "11.22.33.44"
	ipTrustTestHeader = "X-GateMan-Viewer-IP"
)

var ipTrustTestShared = []string{"11.200.0.0/16", "2400:aa00::/32"}

type ipTrustTestCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func ipTrustTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal("합성 키를 만들지 못함")
	}
	return key
}

// 모든 합성 CA의 이름이 같으므로 이름만으로는 구별되지 않는다.
func newIPTrustTestCA(t *testing.T) *ipTrustTestCA {
	t.Helper()
	key := ipTrustTestKey(t)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "synthetic-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal("합성 CA를 만들지 못함")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal("합성 CA를 읽지 못함")
	}
	return &ipTrustTestCA{cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *ipTrustTestCA) issue(t *testing.T, usage x509.ExtKeyUsage, until time.Time) tls.Certificate {
	t.Helper()
	key := ipTrustTestKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "synthetic-bastion"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     until,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal("합성 인증서를 만들지 못함")
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (ca *ipTrustTestCA) client(t *testing.T) tls.Certificate {
	t.Helper()
	return ca.issue(t, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
}

func ipTrustTestFingerprint(cert tls.Certificate) string {
	digest := sha256.Sum256(cert.Certificate[0])
	return hex.EncodeToString(digest[:])
}

func ipTrustTestNew(t *testing.T, ca *ipTrustTestCA, pinned tls.Certificate) *ipTrust {
	t.Helper()
	trust, err := newIPTrust(ca.pem, ipTrustTestFingerprint(pinned), ipTrustTestShared)
	if err != nil {
		t.Fatal("올바른 신뢰 설정을 거절함")
	}
	return trust
}

// ipTrustTestServer는 루프백에서만 듣고, 핸들러에 닿은 마지막 요청을 돌려주는 서버를 연다.
func ipTrustTestServer(t *testing.T, trust *ipTrust, config *tls.Config) (*httptest.Server, *atomic.Pointer[http.Request]) {
	t.Helper()
	seen := new(atomic.Pointer[http.Request])
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen.Store(r) }))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	config.MinVersion = tls.VersionTLS13
	trust.secure(config)
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, seen
}

// ipTrustTestCall은 새 연결로 요청 하나를 보내고 응답을 받았는지 돌려준다.
// 서버가 알린 CA와 맞지 않는 인증서도 그대로 보낸다. 빈 인증서는 보내지 않는 것과 같다.
func ipTrustTestCall(t *testing.T, server *httptest.Server, cert tls.Certificate, cache tls.ClientSessionCache, header http.Header) bool {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS13, ClientSessionCache: cache,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil },
		},
	}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequest(http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal("합성 요청을 만들지 못함")
	}
	if header != nil {
		request.Header = header
	}
	response, err := (&http.Client{Transport: transport, Timeout: 10 * time.Second}).Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	return err == nil && response.StatusCode == http.StatusOK
}

func TestIPTrustHandshake(t *testing.T) {
	ca, foreign := newIPTrustTestCA(t), newIPTrustTestCA(t)
	good, other, outsider := ca.client(t), ca.client(t), foreign.client(t)
	serverOnly := ca.issue(t, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	expired := ca.issue(t, x509.ExtKeyUsageClientAuth, time.Now().Add(-time.Minute))
	for _, c := range []struct {
		name         string
		pinned, sent tls.Certificate
		want         bool
	}{
		{"CA와 지문 일치", good, good, true},
		{"같은 CA의 다른 지문", good, other, false},
		{"다른 CA와 다른 지문", good, outsider, false},
		{"지문은 같지만 다른 CA", outsider, outsider, false},
		{"인증서 없음", good, tls.Certificate{}, false},
		{"서버 용도 인증서", serverOnly, serverOnly, false},
		{"만료된 인증서", expired, expired, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			server, seen := ipTrustTestServer(t, ipTrustTestNew(t, ca, c.pinned), &tls.Config{})
			if got := ipTrustTestCall(t, server, c.sent, nil, nil); got != c.want {
				t.Errorf("연결 허용 = %v, 기대 %v", got, c.want)
			}
			if got := seen.Load() != nil; got != c.want {
				t.Errorf("핸들러 도달 = %v, 기대 %v", got, c.want)
			}
		})
	}
}

func TestIPTrustSecureOverridesConfig(t *testing.T) {
	ca := newIPTrustTestCA(t)
	good, other := ca.client(t), ca.client(t)
	trust := ipTrustTestNew(t, ca, good)

	lax := &tls.Config{ClientAuth: tls.NoClientCert}
	lax.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return &tls.Config{}, nil }
	server, _ := ipTrustTestServer(t, trust, lax)
	if ipTrustTestCall(t, server, other, nil, nil) {
		t.Error("느슨한 기존 설정이 지문 검증을 건너뜀")
	}

	strict := &tls.Config{VerifyConnection: func(tls.ConnectionState) error { return errServeTLS }}
	server, _ = ipTrustTestServer(t, trust, strict)
	if ipTrustTestCall(t, server, good, nil, nil) {
		t.Error("기존 VerifyConnection의 거절을 무시함")
	}
}

// 지문을 교체한 뒤에는 이전 인증서로 얻은 세션을 재개할 수 없어야 한다.
func TestIPTrustResumption(t *testing.T) {
	ca := newIPTrustTestCA(t)
	good, next := ca.client(t), ca.client(t)
	ticket := [][32]byte{{1, 2, 3}}
	config := func() *tls.Config {
		c := &tls.Config{}
		c.SetSessionTicketKeys(ticket)
		return c
	}
	cache := tls.NewLRUClientSessionCache(1)

	server, seen := ipTrustTestServer(t, ipTrustTestNew(t, ca, good), config())
	for range 2 {
		if !ipTrustTestCall(t, server, good, cache, nil) {
			t.Fatal("올바른 인증서를 거절함")
		}
	}
	if !seen.Load().TLS.DidResume {
		t.Fatal("대조군이 세션을 재개하지 않음")
	}

	server, seen = ipTrustTestServer(t, ipTrustTestNew(t, ca, next), config())
	if ipTrustTestCall(t, server, good, cache, nil) || seen.Load() != nil {
		t.Error("이전 지문의 세션을 받아들임")
	}
}

// ipTrustTestEvidence는 실제 합성 핸드셰이크를 거친 서버 쪽 연결 상태를 돌려준다.
func ipTrustTestEvidence(t *testing.T) (*ipTrust, *ipTrustTestCA, *tls.ConnectionState) {
	t.Helper()
	ca := newIPTrustTestCA(t)
	good := ca.client(t)
	trust := ipTrustTestNew(t, ca, good)
	server, seen := ipTrustTestServer(t, trust, &tls.Config{})
	if !ipTrustTestCall(t, server, good, nil, http.Header{ipTrustTestHeader: {ipTrustTestV4}}) {
		t.Fatal("올바른 인증서를 거절함")
	}
	r := seen.Load()
	if ip, ok := trust.viewer(r); !ok || ip != netip.MustParseAddr(ipTrustTestV4) {
		t.Fatal("검증한 연결의 접속자 주소를 받지 않음")
	}
	return trust, ca, r.TLS
}

func ipTrustTestRequest(state *tls.ConnectionState, values ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.TLS = state
	for _, value := range values {
		r.Header.Add(ipTrustTestHeader, value)
	}
	return r
}

func TestIPTrustViewerAddress(t *testing.T) {
	const ones = ":ffff:ffff:ffff:ffff:ffff:ffff"
	trust, _, state := ipTrustTestEvidence(t)
	for _, c := range []struct {
		name, value, want string // want가 비면 거절
	}{
		{"일반 v4", ipTrustTestV4, ipTrustTestV4},
		{"v4를 품은 v6", "::ffff:11.22.33.44", ipTrustTestV4},
		{"v4를 품은 대문자 16진수 v6", "::FFFF:0B16:212C", ipTrustTestV4},
		{"대문자와 앞자리 0이 있는 v6", "2400:00AB::000C", "2400:ab::c"},

		{"빈 값", "", ""},
		{"v4 포트", "11.22.33.44:443", ""},
		{"v6 대괄호", "[2400:ab::c]", ""},
		{"v6 포트", "[2400:ab::c]:443", ""},
		{"zone", "2400:ab::c%eth0", ""},
		{"v4를 품은 v6의 zone", "::ffff:11.22.33.44%eth0", ""},
		{"목록", "11.22.33.44, 11.22.33.45", ""},
		{"공백", " 11.22.33.44", ""},
		{"CIDR", "11.22.33.44/32", ""},
		{"앞자리 0이 있는 v4", "11.22.33.044", ""},
		{"이름", "viewer.example", ""},

		{"v4 미지정", "0.0.0.0", ""},
		{"v4 현재 네트워크", "0.1.2.3", ""},
		{"v4 사설 10", "10.0.0.1", ""},
		{"v4 사설 172", "172.16.0.1", ""},
		{"v4 사설 192", "192.168.0.1", ""},
		{"v4를 품은 v6 사설", "::ffff:10.0.0.1", ""},
		{"v4 루프백", "127.0.0.1", ""},
		{"v4를 품은 v6 루프백", "::ffff:127.0.0.1", ""},
		{"v4 링크 로컬", "169.254.1.1", ""},
		{"v4 통신사 공유", "100.64.0.1", ""},
		{"v4 통신사 공유 직전", "100.63.255.255", "100.63.255.255"},
		{"v4 통신사 공유 직후", "100.128.0.0", "100.128.0.0"},
		{"v4 문서용", "203.0.113.1", ""},
		{"v4 성능 시험용", "198.19.255.255", ""},
		{"v4 멀티캐스트", "224.0.0.1", ""},
		{"v4 예약", "240.0.0.1", ""},
		{"v4 브로드캐스트", "255.255.255.255", ""},

		{"v6 미지정", "::", ""},
		{"v6 루프백", "::1", ""},
		{"v6 v4 호환", "::11.22.33.44", ""},
		{"v6 NAT64", "64:ff9b::b16:212c", ""},
		{"v6 고유 로컬", "fd00::1", ""},
		{"v6 링크 로컬", "fe80::1", ""},
		{"v6 멀티캐스트", "ff02::1", ""},
		{"v6 공개 범위 직전", "1fff:ffff" + ones, ""},
		{"v6 공개 범위 처음", "2000::", "2000::"},
		{"v6 공개 범위 끝", "3fff:ffff" + ones, "3fff:ffff" + ones},
		{"v6 공개 범위 직후", "4000::", ""},
		{"v6 프로토콜 할당 끝", "2001:1ff" + ones, ""},
		{"v6 프로토콜 할당 직후", "2001:200::", "2001:200::"},
		{"v6 문서용 직전", "2001:db7" + ones, "2001:db7" + ones},
		{"v6 문서용", "2001:db8::1", ""},
		{"v6 문서용 직후", "2001:db9::", "2001:db9::"},
		{"v6 6to4 끝", "2002:ffff" + ones, ""},
		{"v6 6to4 직후", "2003::", "2003::"},
		{"v6 새 문서용 끝", "3fff:fff" + ones, ""},
		{"v6 새 문서용 직후", "3fff:1000::", "3fff:1000::"},

		{"v4 공유 주소 직전", "11.199.255.255", "11.199.255.255"},
		{"v4 공유 주소 처음", "11.200.0.0", ""},
		{"v4 공유 주소 끝", "11.200.255.255", ""},
		{"v4 공유 주소 직후", "11.201.0.0", "11.201.0.0"},
		{"v4를 품은 v6 공유 주소", "::ffff:11.200.0.1", ""},
		{"v6 공유 주소 직전", "2400:a9ff" + ones, "2400:a9ff" + ones},
		{"v6 공유 주소 처음", "2400:aa00::", ""},
		{"v6 공유 주소 끝", "2400:aa00" + ones, ""},
		{"v6 공유 주소 직후", "2400:aa01::", "2400:aa01::"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ip, ok := trust.viewer(ipTrustTestRequest(state, c.value))
			if ok != (c.want != "") {
				t.Fatalf("허용 = %v, 기대 %v", ok, c.want != "")
			}
			if ok && ip.String() != c.want {
				t.Error("정규화한 주소가 기대와 다름")
			}
			if !ok && ip.IsValid() {
				t.Error("거절하면서 주소를 돌려줌")
			}
		})
	}
}

func TestIPTrustViewerHeader(t *testing.T) {
	trust, _, state := ipTrustTestEvidence(t)
	forged := ipTrustTestRequest(state)
	for _, name := range []string{"X-Forwarded-For", "X-Real-IP", "True-Client-IP", "CloudFront-Viewer-Address"} {
		forged.Header.Set(name, ipTrustTestV4)
	}
	forged.Header.Set("Forwarded", "for="+ipTrustTestV4)
	forged.RemoteAddr = "11.22.33.45:1234"
	if _, ok := trust.viewer(forged); ok {
		t.Error("다른 헤더나 접속 주소로 대신함")
	}
	forged.Header.Set(ipTrustTestHeader, "11.22.33.46")
	if ip, ok := trust.viewer(forged); !ok || ip != netip.MustParseAddr("11.22.33.46") {
		t.Error("위조한 다른 헤더가 판단을 바꿈")
	}

	if _, ok := trust.viewer(ipTrustTestRequest(state, ipTrustTestV4, ipTrustTestV4)); ok {
		t.Error("중복 헤더를 받아들임")
	}
	alias := ipTrustTestRequest(state, ipTrustTestV4)
	alias.Header["X_gateman_viewer_ip"] = []string{ipTrustTestV4}
	if _, ok := trust.viewer(alias); ok {
		t.Error("밑줄 별칭과 겹친 헤더를 받아들임")
	}
}

func TestIPTrustViewerPeer(t *testing.T) {
	trust, _, state := ipTrustTestEvidence(t)
	for _, c := range []struct {
		name, peer string
		want       bool
	}{
		{"다른 접속 주소", "11.22.33.45:1234", true},
		{"같은 접속 주소", "11.22.33.44:1234", false},
		{"v6로 적은 같은 접속 주소", "[::ffff:11.22.33.44]:1234", false},
		{"접속 주소 없음", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := ipTrustTestRequest(state, ipTrustTestV4)
			r.RemoteAddr = c.peer
			if _, ok := trust.viewer(r); ok != c.want {
				t.Errorf("허용 = %v, 기대 %v", ok, c.want)
			}
		})
	}
}

func TestIPTrustViewerEvidence(t *testing.T) {
	trust, ca, state := ipTrustTestEvidence(t)
	other := ipTrustTestNew(t, ca, ca.client(t))

	unfinished, unverified, anonymous, mixed := *state, *state, *state, *state
	unfinished.HandshakeComplete = false
	unverified.VerifiedChains = nil
	anonymous.PeerCertificates = nil
	mixed.VerifiedChains = [][]*x509.Certificate{{ca.cert}}
	for _, c := range []struct {
		name  string
		trust *ipTrust
		state *tls.ConnectionState
		want  bool
	}{
		{"검증한 연결", trust, state, true},
		{"TLS 없음", trust, nil, false},
		{"빈 상태", trust, &tls.ConnectionState{}, false},
		{"끝나지 않은 핸드셰이크", trust, &unfinished, false},
		{"검증한 사슬 없음", trust, &unverified, false},
		{"상대 인증서 없음", trust, &anonymous, false},
		{"사슬과 상대 인증서 불일치", trust, &mixed, false},
		{"다른 지문", other, state, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, ok := c.trust.viewer(ipTrustTestRequest(c.state, ipTrustTestV4)); ok != c.want {
				t.Errorf("허용 = %v, 기대 %v", ok, c.want)
			}
		})
	}
}

func TestNewIPTrustRejects(t *testing.T) {
	ca := newIPTrustTestCA(t)
	leaf := ca.client(t)
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})
	brokenPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("synthetic")})
	otherPEM := pem.EncodeToMemory(&pem.Block{Type: "SYNTHETIC", Bytes: ca.cert.Raw})
	join := func(parts ...[]byte) []byte {
		var all []byte
		for _, part := range parts {
			all = append(all, part...)
		}
		return all
	}
	print, shared := strings.Repeat("ab", 32), ipTrustTestShared
	for _, c := range []struct {
		name        string
		ca          []byte
		fingerprint string
		exclusions  []string
		want        error
	}{
		{"올바른 설정", ca.pem, print, shared, nil},
		{"CA 둘", join(ca.pem, newIPTrustTestCA(t).pem), print, shared, nil},
		{"CA 없음", nil, print, shared, errServeTLS},
		{"PEM이 아닌 CA", []byte("synthetic"), print, shared, errServeTLS},
		{"CA가 아닌 인증서", leafPEM, print, shared, errServeTLS},
		{"깨진 인증서가 섞인 CA", join(ca.pem, brokenPEM), print, shared, errServeTLS},
		{"다른 종류의 블록이 섞인 CA", join(ca.pem, otherPEM), print, shared, errServeTLS},
		{"뒤에 다른 내용이 붙은 CA", join(ca.pem, []byte("synthetic")), print, shared, errServeTLS},
		{"지문 없음", ca.pem, "", shared, errServeTLS},
		{"대문자 지문", ca.pem, strings.ToUpper(print), shared, errServeTLS},
		{"짧은 지문", ca.pem, print[2:], shared, errServeTLS},
		{"긴 지문", ca.pem, print + "ab", shared, errServeTLS},
		{"16진수가 아닌 지문", ca.pem, strings.Repeat("zz", 32), shared, errServeTLS},
		{"구분자가 있는 지문", ca.pem, strings.Repeat("ab:", 21) + "a", shared, errServeTLS},
		{"제외 목록 없음", ca.pem, print, nil, errServeConfig},
		{"빈 제외 목록", ca.pem, print, []string{}, errServeConfig},
		{"빈 제외 항목", ca.pem, print, []string{shared[0], ""}, errServeConfig},
		{"길이 없는 제외 항목", ca.pem, print, []string{"11.200.0.1"}, errServeConfig},
		{"호스트 비트가 남은 제외 항목", ca.pem, print, []string{"11.200.0.1/16"}, errServeConfig},
		{"전체 범위 제외 항목", ca.pem, print, []string{"0.0.0.0/0"}, errServeConfig},
		{"v4를 품은 v6 제외 항목", ca.pem, print, []string{"::ffff:11.200.0.0/112"}, errServeConfig},
	} {
		t.Run(c.name, func(t *testing.T) {
			trust, err := newIPTrust(c.ca, c.fingerprint, c.exclusions)
			if err != c.want {
				t.Error("고정 오류가 기대와 다름")
			}
			if (trust != nil) != (c.want == nil) {
				t.Error("오류와 반환값이 맞지 않음")
			}
		})
	}
}
