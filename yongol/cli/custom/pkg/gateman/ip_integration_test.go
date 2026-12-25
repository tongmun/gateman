package gateman

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// 격리 PostgreSQL의 실제 장부, 실제 신뢰 확인, 실제 진입점을 이어서 시험한다. 바스티온과 원본은 루프백의 합성 서버다.
// openIPGuard는 AWS 설정을 읽으므로 부르지 않고, 같은 부품을 WAF 없이 조립한다. 동기화는 돌리지 않는다.
// 실패 메시지에는 IP, 입력값, 원래 오류를 쓰지 않는다.

const ipIntegrationMissing = "/missing" // 원본이 404로 답하는 경로

// ipIntegration은 여러 파드가 함께 쓰는 합성 바스티온 인증서와 원본이다.
type ipIntegration struct {
	site    string
	clock   *atomic.Int64
	ca      *ipTrustTestCA
	bastion tls.Certificate
	origin  *url.URL
	trusted *x509.CertPool // 원본의 신뢰 루트
	reached atomic.Int64
	leaked  atomic.Bool // 신뢰 헤더가 원본까지 전달됐다.
}

func newIPIntegration(t *testing.T) *ipIntegration {
	t.Helper()
	f := &ipIntegration{site: ipStoreTestSite(t), clock: ipStoreTestClock(), ca: newIPTrustTestCA(t)}
	f.bastion = f.ca.client(t)
	f.origin, f.trusted = proxyTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		f.reached.Add(1)
		for name := range r.Header {
			if proxyTrusted.MatchString(proxyName(name)) {
				f.leaked.Store(true)
			}
		}
		if r.URL.Path == ipIntegrationMissing {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusCreated)
	})
	return f
}

// ipIntegrationPod는 장부 연결과 진입점을 따로 가진 GateMan 하나다.
type ipIntegrationPod struct {
	store    *ipStore
	guard    *ipGuard
	observer *entryObserver
	address  string
	roots    *x509.CertPool // 진입점 서버 인증서의 신뢰 루트
	stop     func()         // 진입점이 끝난 뒤 장부를 닫는다.
}

func (f *ipIntegration) start(t *testing.T) *ipIntegrationPod {
	t.Helper()
	store := ipStoreTestOpen(t, f.site, f.clock)
	trust := ipTrustTestNew(t, f.ca, f.bastion)
	worker := newIPSync(filepath.Join(t.TempDir(), "none.sock"), store.snapshot, nil)
	guard := &ipGuard{
		harden:     trust.secure,
		viewer:     trust.viewer,
		isBlocked:  store.blocked,
		violation:  ipViolation,
		violate:    store.violate,
		syncRun:    worker.run,
		syncWake:   worker.wake,
		syncTotals: worker.totals,
		closeStore: store.close,
	}
	observer := newEntryObserver(mustContract(t))
	observer.guard = guard
	handler, err := serveProxy(serveConfig{
		mode: serveModeWebsite, host: proxyTestHost, upstream: f.origin.String(), policy: serveModeWebsite,
	}, f.trusted, observer)
	if err != nil {
		t.Fatal("합성 진입점을 만들지 못함")
	}

	roots, cert, _ := relayTestCerts(t)
	listener := relayTestListen(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	result := make(chan error, 1)
	go func() { result <- serveEntry(ctx, listener, cert, handler, guard.secure) }()
	return &ipIntegrationPod{
		store: store, guard: guard, observer: observer, address: listener.Addr().String(), roots: roots,
		stop: func() {
			t.Helper()
			cancel()
			select {
			case err := <-result:
				if err != nil {
					t.Fatal("진입점이 정상 종료하지 않음")
				}
			case <-time.After(relayTestWait):
				t.Fatal("진입점이 끝나지 않음")
			}
			guard.close()
		},
	}
}

// send는 cert를 낸 새 연결로 요청 하나를 보내고 상태를 돌려준다. 응답을 받지 못하면 0이다.
func (p *ipIntegrationPod) send(t *testing.T, cert tls.Certificate, method, target, body string, header http.Header) int {
	t.Helper()
	r, err := http.NewRequest(method, "https://"+p.address+target, strings.NewReader(body))
	if err != nil {
		t.Fatal("합성 요청을 만들지 못함")
	}
	r.Host = proxyTestHost
	for name, values := range header {
		r.Header[name] = values // 밑줄이나 중복이 있는 헤더도 그대로 보낸다.
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 2 * relayTestWait, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			RootCAs: p.roots, ServerName: "tongmun.test", MinVersion: tls.VersionTLS13,
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil },
		},
	}}
	response, err := client.Do(r)
	if err != nil {
		return 0
	}
	defer response.Body.Close()
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		t.Fatal("응답을 끝까지 읽지 못함")
	}
	return response.StatusCode
}

func ipIntegrationViewer(ip netip.Addr) http.Header {
	return http.Header{http.CanonicalHeaderKey(ipTrustTestHeader): {ip.String()}}
}

func ipIntegrationQuery(value string) string { return "/?" + url.Values{"q": {value}}.Encode() }

// want는 바스티온이 ip의 요청을 전했을 때의 상태와, 그 요청이 원본에 닿았는지를 확인한다.
func (f *ipIntegration) want(t *testing.T, p *ipIntegrationPod, stage string, ip netip.Addr, method, target, body string, status int) {
	t.Helper()
	before := f.reached.Load()
	if got := p.send(t, f.bastion, method, target, body, ipIntegrationViewer(ip)); got != status {
		t.Fatalf("%s: 상태 %d, 기대 %d", stage, got, status)
	}
	forwarded := int64(0)
	if status == http.StatusCreated || status == http.StatusNotFound {
		forwarded = 1
	}
	if got := f.reached.Load() - before; got != forwarded {
		t.Fatalf("%s: 원본 도달 %d번, 기대 %d번", stage, got, forwarded)
	}
}

func (p *ipIntegrationPod) totals(t *testing.T, rejected, refused, added uint64) {
	t.Helper()
	g := p.guard
	if g.rejected.Load() != rejected || g.refused.Load() != refused || g.added.Load() != added || g.failed.Load() != 0 {
		t.Errorf("집계: 거절 %d, 차단 %d, 추가 %d, 오류 %d; 기대 %d, %d, %d, 0",
			g.rejected.Load(), g.refused.Load(), g.added.Load(), g.failed.Load(), rejected, refused, added)
	}
}

func TestIPIntegrationBlocksInjection(t *testing.T) {
	ipStoreTestSite(t) // 격리 DB가 없으면 전체를 건너뛴다.
	for _, c := range []struct{ name, method, target, body string }{
		{"쿼리 XSS", http.MethodGet, ipIntegrationQuery(injectionTestXSS), ""},
		{"태그 없는 본문 XSS", http.MethodPost, "/notes", `{"text":"` + injectionTestAttr + `"}`},
		{"쿼리 SQLi", http.MethodGet, ipIntegrationQuery(injectionTestSQLi), ""},
		{"본문 SQLi", http.MethodPost, "/notes", `{"text":"` + injectionTestSQLi + `"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newIPIntegration(t)
			p := f.start(t)
			attacker, other := ipStoreTestAddr(1), ipStoreTestAddr(2)
			f.want(t, p, "위반 전", attacker, http.MethodGet, "/", "", http.StatusCreated)
			f.want(t, p, "첫 위반", attacker, c.method, c.target, c.body, http.StatusForbidden)

			// 차단 중에는 정상 요청도 막고, 다시 위반해도 단계와 만료가 그대로다.
			f.want(t, p, "차단 중 정상 요청", attacker, http.MethodGet, "/", "", http.StatusTooManyRequests)
			f.want(t, p, "차단 중 위반", attacker, c.method, c.target, c.body, http.StatusTooManyRequests)
			f.want(t, p, "다른 IP", other, http.MethodGet, "/", "", http.StatusCreated)
			entry := ipStoreTestSnapshot(t, p.store, 2, 1).Entries[0]
			if entry.IP != attacker.String() || entry.Until != ipStoreTestStart+60 || entry.WAF {
				t.Fatal("첫 차단의 대상, 만료 또는 WAF 대상 여부가 다름")
			}

			f.clock.Store(ipStoreTestStart + 59)
			f.want(t, p, "만료 직전", attacker, http.MethodGet, "/", "", http.StatusTooManyRequests)
			f.clock.Store(ipStoreTestStart + 60)
			f.want(t, p, "만료", attacker, http.MethodGet, "/", "", http.StatusCreated)
			f.want(t, p, "재위반", attacker, c.method, c.target, c.body, http.StatusForbidden)
			f.want(t, p, "재차단", attacker, http.MethodGet, "/", "", http.StatusTooManyRequests)
			if ipStoreTestSnapshot(t, p.store, 3, 1).Entries[0].Until != ipStoreTestStart+60+120 {
				t.Fatal("재위반의 차단이 2분이 아님")
			}
			p.totals(t, 0, 4, 2)
			p.stop()
			if f.leaked.Load() {
				t.Error("신뢰 헤더가 원본에 전달됨")
			}
		})
	}
}

func TestIPIntegrationRestart(t *testing.T) {
	f := newIPIntegration(t)
	attacker, threat := ipStoreTestAddr(1), ipIntegrationQuery(injectionTestSQLi)

	p := f.start(t)
	f.want(t, p, "첫 위반", attacker, http.MethodGet, threat, "", http.StatusForbidden)
	before := ipStoreTestSnapshot(t, p.store, 2, 1)
	p.stop()

	p = f.start(t)
	f.want(t, p, "재시작 뒤 차단", attacker, http.MethodGet, "/", "", http.StatusTooManyRequests)
	if !reflect.DeepEqual(ipStoreTestSnapshot(t, p.store, 2, 1), before) {
		t.Fatal("재시작 뒤 목록이 바뀜")
	}
	p.totals(t, 0, 1, 0)
	p.stop()

	// 멈춘 동안 만료되면 풀리지만 위반 단계는 남는다.
	f.clock.Add(60)
	p = f.start(t)
	f.want(t, p, "멈춘 동안 만료", attacker, http.MethodGet, "/", "", http.StatusCreated)
	f.want(t, p, "재위반", attacker, http.MethodGet, threat, "", http.StatusForbidden)
	f.want(t, p, "재차단", attacker, http.MethodGet, "/", "", http.StatusTooManyRequests)
	if ipStoreTestSnapshot(t, p.store, 3, 1).Entries[0].Until != f.clock.Load()+120 {
		t.Fatal("재시작 뒤 위반 단계를 잃음")
	}
	p.stop()
}

func TestIPIntegrationForgedHeaders(t *testing.T) {
	f := newIPIntegration(t)
	p := f.start(t)
	attacker, victim := ipStoreTestAddr(1), ipStoreTestAddr(2)
	threat := ipIntegrationQuery(injectionTestXSS)
	viewer := http.CanonicalHeaderKey(ipTrustTestHeader)
	forge := func(header http.Header) http.Header {
		for _, name := range []string{"X-Forwarded-For", "X-Real-Ip", "True-Client-Ip"} {
			header[name] = []string{victim.String()}
		}
		header["Cloudfront-Viewer-Address"] = []string{victim.String() + ":443"}
		header["Forwarded"] = []string{"for=" + victim.String()}
		return header
	}

	// 바스티온 인증서가 없으면 올바른 접속자 헤더를 보내도 연결할 수 없다.
	for _, c := range []struct {
		name string
		cert tls.Certificate
	}{
		{"인증서 없음", tls.Certificate{}},
		{"같은 CA의 다른 인증서", f.ca.client(t)},
		{"다른 CA의 인증서", newIPTrustTestCA(t).client(t)},
	} {
		if got := p.send(t, c.cert, http.MethodGet, threat, "", ipIntegrationViewer(victim)); got != 0 {
			t.Errorf("%s: 상태 %d를 받음", c.name, got)
		}
	}
	p.totals(t, 0, 0, 0)

	// 접속자 주소를 확정할 수 없으면 검사와 장부에 닿기 전에 거절한다.
	unproven := []struct {
		name   string
		header http.Header
	}{
		{"다른 헤더만", forge(http.Header{})},
		{"중복", http.Header{viewer: {victim.String(), attacker.String()}}},
		{"밑줄 별칭과 중복", http.Header{viewer: {attacker.String()}, "X_Gateman_Viewer_Ip": {victim.String()}}},
		{"목록", http.Header{viewer: {attacker.String() + ", " + victim.String()}}},
		{"사설 주소", http.Header{viewer: {"10.0.0.1"}}},
		{"중계 주소", http.Header{viewer: {"11.200.0.1"}}},
	}
	for _, c := range unproven {
		if got := p.send(t, f.bastion, http.MethodGet, threat, "", c.header); got != http.StatusForbidden {
			t.Errorf("%s: 상태 %d, 기대 %d", c.name, got, http.StatusForbidden)
		}
	}
	rejected := uint64(len(unproven))
	p.totals(t, rejected, 0, 0)
	p.observer.mu.Lock()
	inspected := p.observer.injection.inspected
	p.observer.mu.Unlock()
	if inspected != 0 || f.reached.Load() != 0 {
		t.Errorf("거절할 요청을 검사 %d번, 전달 %d번 함", inspected, f.reached.Load())
	}
	ipStoreTestSnapshot(t, p.store, 1, 0)

	// 검증한 주소만 차단하고, 위조한 다른 헤더로 남을 막거나 차단을 피할 수 없다.
	for _, c := range []struct {
		name, target string
		viewer       netip.Addr
		status       int
	}{
		{"위조 헤더를 붙인 위반", threat, attacker, http.StatusForbidden},
		{"위조 헤더로 회피", "/", attacker, http.StatusTooManyRequests},
		{"헤더에 적힌 다른 IP", "/", victim, http.StatusCreated},
	} {
		if got := p.send(t, f.bastion, http.MethodGet, c.target, "", forge(ipIntegrationViewer(c.viewer))); got != c.status {
			t.Errorf("%s: 상태 %d, 기대 %d", c.name, got, c.status)
		}
	}
	if ipStoreTestSnapshot(t, p.store, 2, 1).Entries[0].IP != attacker.String() {
		t.Error("검증한 접속자가 아닌 IP를 차단함")
	}
	p.totals(t, rejected, 1, 1)
	p.stop()
	if f.reached.Load() != 1 || f.leaked.Load() {
		t.Errorf("원본 도달 %d번, 신뢰 헤더 전달 %v", f.reached.Load(), f.leaked.Load())
	}
}

func TestIPIntegrationDoesNotPromote(t *testing.T) {
	f := newIPIntegration(t)
	p := f.start(t)
	visitor := ipStoreTestAddr(1)
	const repeats = 5
	for range repeats {
		f.want(t, p, "쿼리 HTML", visitor, http.MethodGet, ipIntegrationQuery(injectionTestHTML), "", http.StatusForbidden)
		f.want(t, p, "본문 HTML", visitor, http.MethodPost, "/notes", `{"text":"`+injectionTestHTML+`"}`, http.StatusForbidden)
		f.want(t, p, "없는 경로", visitor, http.MethodGet, ipIntegrationMissing, "", http.StatusNotFound)
	}
	f.want(t, p, "이후 정상 요청", visitor, http.MethodGet, "/", "", http.StatusCreated)

	p.observer.mu.Lock()
	totals := p.observer.injection
	p.observer.mu.Unlock()
	if totals.html != 2*repeats || totals.xss != 0 || totals.sqli != 0 {
		t.Errorf("HTML만 탐지한 시험이 아님: HTML %d, XSS %d, SQLi %d", totals.html, totals.xss, totals.sqli)
	}
	ipStoreTestSnapshot(t, p.store, 1, 0)
	p.totals(t, 0, 0, 0)
	p.stop()
}
