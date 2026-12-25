package gateman

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const ipGuardTestConfig = `{"site":"site.example.invalid","bastionCertSHA256":"synthetic-print",` +
	`"excludedCIDRs":["192.0.2.0/24","2001:db8::/32"],` +
	`"wafIPv4":{"name":"synthetic-four","id":"id-four"},"wafIPv6":{"name":"synthetic-six","id":"id-six"}}`

func TestParseIPGuardConfig(t *testing.T) {
	c, err := parseIPGuardConfig([]byte(ipGuardTestConfig), serveTestHost)
	if err != nil || c.fingerprint != "synthetic-print" ||
		!slices.Equal(c.exclusions, []string{"192.0.2.0/24", "2001:db8::/32"}) ||
		c.v4 != (ipSetRef{Name: "synthetic-four", ID: "id-four"}) ||
		c.v6 != (ipSetRef{Name: "synthetic-six", ID: "id-six"}) {
		t.Fatal("올바른 설정을 그대로 읽지 못함")
	}

	for _, c := range []struct{ name, old, new string }{
		{"빈 파일", ipGuardTestConfig, ""},
		{"배열", ipGuardTestConfig, "[]"},
		{"뒤따르는 값", `"id-six"}}`, `"id-six"}} {}`},
		{"미정의 키", `{"site"`, `{"extra":1,"site"`},
		{"중복 키", `{"site"`, `{"site":"site.example.invalid","site"`},
		{"키 누락", `"bastionCertSHA256":"synthetic-print",`, ""},
		{"키 대소문자", `"site"`, `"Site"`},
		{"다른 사이트", serveTestHost, "other.example.invalid"},
		{"빈 지문", "synthetic-print", ""},
		{"지문 자료형", `"synthetic-print"`, "1"},
		{"제외 목록 null", `["192.0.2.0/24","2001:db8::/32"]`, "null"},
		{"제외 목록 자료형", `"192.0.2.0/24"`, "1"},
		{"세트 null", `{"name":"synthetic-six","id":"id-six"}`, "null"},
		{"세트의 미정의 키", `"id":"id-six"`, `"id":"id-six","extra":1`},
		{"세트의 중복 키", `"id":"id-six"`, `"id":"id-six","id":"id-six"`},
		{"세트의 키 누락", `,"id":"id-six"`, ""},
		{"세트의 빈 이름", "synthetic-six", ""},
		{"같은 이름", "synthetic-six", "synthetic-four"},
		{"같은 ID", "id-six", "id-four"},
	} {
		t.Run(c.name, func(t *testing.T) {
			text := strings.Replace(ipGuardTestConfig, c.old, c.new, 1)
			if text == ipGuardTestConfig {
				t.Fatal("시험 설정이 바뀌지 않았다")
			}
			if _, err := parseIPGuardConfig([]byte(text), serveTestHost); err != errServeConfig {
				t.Error("잘못된 설정을 고정 오류로 거절하지 않음")
			}
		})
	}
}

// 장부와 AWS 설정에 닿기 전에 끝나는 경우만 시험한다.
func TestOpenIPGuardBeforeStore(t *testing.T) {
	for _, c := range []struct {
		name, text string
		want       error
	}{
		{"설정 없음", "", nil},
		{"설정 오류", "synthetic", errServeConfig},
		{"바스티온 CA 없음", ipGuardTestConfig, errServeTLS},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if c.text != "" {
				if err := os.WriteFile(filepath.Join(dir, "ip.json"), []byte(c.text), 0o600); err != nil {
					t.Fatal("시험 설정을 쓰지 못함")
				}
			}
			if g, err := openIPGuard(context.Background(), dir, dir, serveTestHost); g != nil || err != c.want {
				t.Error("예상한 고정 오류와 nil이 아님")
			}
		})
	}
	t.Run("읽을 수 없는 설정", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "ip.json"), 0o700); err != nil {
			t.Fatal("시험 폴더를 만들지 못함")
		}
		if g, err := openIPGuard(context.Background(), dir, dir, serveTestHost); g != nil || err != errServeConfig {
			t.Error("읽기 실패를 설정 없음으로 다룸")
		}
	})
}

func TestNilIPGuard(t *testing.T) {
	var g *ipGuard
	g.run(context.Background())
	g.close()
	config := &tls.Config{}
	g.secure(config)
	if config.ClientAuth != tls.NoClientCert || config.VerifyConnection != nil {
		t.Error("nil인데 TLS 설정을 바꿈")
	}
	if addr, status := g.before(httptest.NewRequest(http.MethodGet, "/", nil)); addr.IsValid() || status != 0 {
		t.Error("nil인데 요청을 판정함")
	}
	for _, status := range []int{0, http.StatusForbidden, http.StatusServiceUnavailable} {
		if g.after(context.Background(), netip.Addr{}, injectionResult{xss: true, status: status}) != status {
			t.Error("nil인데 상태를 바꿈")
		}
	}
	var out bytes.Buffer
	if g.report(&out); out.Len() != 0 {
		t.Error("nil인데 집계를 씀")
	}
}

var (
	ipGuardTestAddr = netip.MustParseAddr("203.0.113.7")
	errIPGuardTest  = errors.New("synthetic")
)

// ipGuardTestFake는 신뢰 확인, 장부, 동기화를 대신한다.
type ipGuardTestFake struct {
	untrusted                      bool
	blocked, confirmed, changed    bool
	blockedErr, confirmErr, addErr error
	lookups, writes, wakes, closes atomic.Uint64
	badContext                     atomic.Bool // 장부 쓰기가 취소됐거나 기한이 없었다.
}

func (f *ipGuardTestFake) guard() *ipGuard {
	return &ipGuard{
		harden: func(c *tls.Config) { c.ClientAuth = tls.RequireAndVerifyClientCert },
		viewer: func(*http.Request) (netip.Addr, bool) { return ipGuardTestAddr, !f.untrusted },
		isBlocked: func(context.Context, netip.Addr) (bool, error) {
			f.lookups.Add(1)
			return f.blocked, f.blockedErr
		},
		violation: func(injectionResult) (bool, error) { return f.confirmed, f.confirmErr },
		violate: func(ctx context.Context, addr netip.Addr) (bool, error) {
			_, limited := ctx.Deadline()
			if ctx.Err() != nil || !limited || addr != ipGuardTestAddr {
				f.badContext.Store(true)
			}
			// 장부처럼 첫 기록만 변경으로 답한다.
			return f.writes.Add(1) == 1 && f.changed, f.addErr
		},
		syncRun:    func(ctx context.Context) { <-ctx.Done() },
		syncWake:   func() { f.wakes.Add(1) },
		syncTotals: func() (uint64, uint64, uint64, uint64) { return 5, 6, 7, 8 },
		closeStore: func() { f.closes.Add(1) },
	}
}

func TestIPGuardBefore(t *testing.T) {
	for _, c := range []struct {
		name                      string
		fake                      *ipGuardTestFake
		status                    int
		lookups                   uint64
		rejected, refused, failed uint64
	}{
		{name: "통과", fake: &ipGuardTestFake{}, lookups: 1},
		{name: "검증하지 못한 접속자", fake: &ipGuardTestFake{untrusted: true}, status: http.StatusForbidden, rejected: 1},
		{name: "차단 중", fake: &ipGuardTestFake{blocked: true}, status: http.StatusTooManyRequests, lookups: 1, refused: 1},
		{name: "장부 장애", fake: &ipGuardTestFake{blockedErr: errIPGuardTest}, status: http.StatusServiceUnavailable, lookups: 1, failed: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := c.fake.guard()
			addr, status := g.before(httptest.NewRequest(http.MethodGet, "/", nil))
			if status != c.status || addr.IsValid() != (c.status == 0) {
				t.Errorf("상태 %d, want %d 또는 주소 반환이 다름", status, c.status)
			}
			if c.fake.lookups.Load() != c.lookups || c.fake.writes.Load() != 0 {
				t.Error("장부 호출 수가 다름")
			}
			if g.rejected.Load() != c.rejected || g.refused.Load() != c.refused || g.failed.Load() != c.failed {
				t.Error("집계가 다름")
			}
		})
	}
}

func TestIPGuardAfter(t *testing.T) {
	xss := injectionResult{checked: true, xss: true, status: http.StatusForbidden}
	sqli := injectionResult{checked: true, sqli: true, status: http.StatusForbidden}
	for _, c := range []struct {
		name                  string
		fake                  *ipGuardTestFake
		noAddr                bool
		result                injectionResult
		writes, added, failed uint64
	}{
		{name: "XSS", fake: &ipGuardTestFake{confirmed: true, changed: true}, result: xss, writes: 1, added: 1},
		{name: "SQLi", fake: &ipGuardTestFake{confirmed: true, changed: true}, result: sqli, writes: 1, added: 1},
		{name: "이미 차단", fake: &ipGuardTestFake{confirmed: true}, result: xss, writes: 1},
		{name: "장부 장애", fake: &ipGuardTestFake{confirmed: true, changed: true, addErr: errIPGuardTest}, result: xss, writes: 1, failed: 1},
		{name: "판정 오류", fake: &ipGuardTestFake{confirmed: true, confirmErr: errIPGuardTest}, result: xss, failed: 1},
		{name: "위반 아님", fake: &ipGuardTestFake{}, result: xss},
		{name: "주소 없음", fake: &ipGuardTestFake{confirmed: true, changed: true}, noAddr: true, result: xss},
		{name: "통과", fake: &ipGuardTestFake{confirmed: true, changed: true}, result: injectionResult{checked: true}},
		{name: "HTML만", fake: &ipGuardTestFake{confirmed: true, changed: true},
			result: injectionResult{checked: true, html: true, status: http.StatusForbidden}},
		{name: "형식 오류", fake: &ipGuardTestFake{confirmed: true, changed: true},
			result: injectionResult{xss: true, failed: true, status: http.StatusBadRequest}},
		{name: "검사 장애", fake: &ipGuardTestFake{confirmed: true, changed: true},
			result: injectionResult{failed: true, status: http.StatusServiceUnavailable}},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, addr := c.fake.guard(), ipGuardTestAddr
			if c.noAddr {
				addr = netip.Addr{}
			}
			// 요청자가 이미 연결을 끊었어도 기록해야 한다.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if got := g.after(ctx, addr, c.result); got != c.result.status {
				t.Errorf("상태 %d, want %d", got, c.result.status)
			}
			if c.fake.badContext.Load() {
				t.Error("장부에 넘긴 맥락이나 주소가 다름")
			}
			if c.fake.writes.Load() != c.writes || c.fake.wakes.Load() != c.added ||
				g.added.Load() != c.added || g.failed.Load() != c.failed {
				t.Error("장부 기록, 동기화 알림, 집계가 다름")
			}
		})
	}
}

func TestIPGuardConcurrentViolations(t *testing.T) {
	const requests = 32
	f := &ipGuardTestFake{confirmed: true, changed: true}
	g := f.guard()
	var wg sync.WaitGroup
	for range requests {
		wg.Go(func() {
			addr, status := g.before(httptest.NewRequest(http.MethodGet, "/", nil))
			if status != 0 ||
				g.after(context.Background(), addr, injectionResult{sqli: true, status: http.StatusForbidden}) != http.StatusForbidden {
				t.Error("동시 요청의 상태가 다름")
			}
			g.report(&bytes.Buffer{})
		})
	}
	wg.Wait()
	if f.writes.Load() != requests || f.wakes.Load() != 1 || g.added.Load() != 1 {
		t.Error("동시 위반의 추가가 한 번이 아님")
	}
}

func TestIPGuardLifecycle(t *testing.T) {
	f := &ipGuardTestFake{}
	g := f.guard()
	config := &tls.Config{}
	if g.secure(config); config.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Error("TLS 설정을 신뢰 확인에 넘기지 않음")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g.run(ctx)
	if f.closes.Load() != 0 {
		t.Error("동기화가 끝나자 장부를 닫음")
	}
	g.close()
	g.close()
	if f.closes.Load() != 1 {
		t.Error("장부를 한 번만 닫지 않음")
	}
}

func TestIPGuardReport(t *testing.T) {
	g := (&ipGuardTestFake{}).guard()
	g.rejected.Store(1)
	g.refused.Store(2)
	g.added.Store(3)
	g.failed.Store(4)
	var out bytes.Buffer
	g.report(&out)
	if out.String() != "ip_rejected=1 ip_blocked=2 ip_added=3 ip_errors=4"+
		" bastion_ok=5 bastion_errors=6 waf_ok=7 waf_errors=8\n" {
		t.Error("고정 형식의 한 줄이 아님")
	}
}
