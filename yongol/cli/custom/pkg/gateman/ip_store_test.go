package gateman

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// 실패 메시지에는 IP를 쓰지 않는다. 아래 주소는 공개 대역 검사를 통과하도록 지어낸 값이며 접속하지 않는다.

func ipStoreTestAddr(n byte) netip.Addr { return netip.AddrFrom4([4]byte{1, 2, 3, n}) }

var ipStoreTestAddr6 = netip.MustParseAddr("2400::1")

const ipStoreTestStart = int64(1_800_000_000)

var ipStoreTestSites atomic.Int64

// ipStoreTestSite는 팀장이 준비한 격리 PostgreSQL에서만 시험을 이어 가고, 겹치지 않는 사이트 이름을 준다.
func ipStoreTestSite(t *testing.T) string {
	t.Helper()
	host := os.Getenv("PGHOST")
	if os.Getenv("GATEMAN_TEST_PG") != "isolated" || os.Getenv("PGDATABASE") != "gate_test" || os.Getenv("PGSERVICE") != "" ||
		!strings.HasPrefix(host, "/tmp/") || filepath.Clean(host) != host || strings.Contains(host, ",") {
		t.Skip("격리된 시험용 PostgreSQL이 없음")
	}
	return fmt.Sprintf("s%d-%d.example.invalid", time.Now().UnixNano(), ipStoreTestSites.Add(1))
}

// ipStoreTestOpen은 파드 하나를 흉내 낸다. clock이 nil이면 DB 시각을 그대로 쓴다.
func ipStoreTestOpen(t *testing.T, site string, clock *atomic.Int64) *ipStore {
	t.Helper()
	s, err := openIPStore(t.Context(), site)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	if clock != nil {
		s.now = func(int64) int64 { return clock.Load() }
	}
	return s
}

func ipStoreTestClock() *atomic.Int64 {
	var clock atomic.Int64
	clock.Store(ipStoreTestStart)
	return &clock
}

func ipStoreTestViolate(t *testing.T, s *ipStore, ip netip.Addr, want bool) {
	t.Helper()
	if got, err := s.violate(t.Context(), ip); err != nil || got != want {
		t.Fatalf("위반 기록 = %v, %v; 기대 %v", got, err, want)
	}
}

func ipStoreTestBlocked(t *testing.T, s *ipStore, ip netip.Addr, want bool) {
	t.Helper()
	if got, err := s.blocked(t.Context(), ip); err != nil || got != want {
		t.Fatalf("차단 여부 = %v, %v; 기대 %v", got, err, want)
	}
}

func ipStoreTestRelease(t *testing.T, s *ipStore, ip netip.Addr, revision int64, want bool) {
	t.Helper()
	if got, err := s.release(t.Context(), ip, revision); err != nil || got != want {
		t.Fatalf("해제 = %v, %v; 기대 %v", got, err, want)
	}
}

func ipStoreTestSnapshot(t *testing.T, s *ipStore, revision int64, entries int) ipSnapshot {
	t.Helper()
	got, err := s.snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if got.Site != s.site || got.Revision != revision || got.Entries == nil || len(got.Entries) != entries {
		t.Fatalf("목록의 세대 %d, 항목 %d개; 기대 %d, %d개", got.Revision, len(got.Entries), revision, entries)
	}
	return got
}

func TestIPStoreDuration(t *testing.T) {
	const until = ipStoreTestStart
	for _, c := range []struct{ last, now, want int64 }{
		{0, until, 60},
		{60, until, 120},
		{960, until, 1920},
		{61440, until, 86400},
		{86400, until, 86400},
		{86400, until + 86399, 86400},
		{86400, until + 86400, 60},
	} {
		if got := ipStoreDuration(c.last, until, c.now); got != c.want {
			t.Errorf("직전 %d초, 만료 후 %d초: %d초, 기대 %d초", c.last, c.now-until, got, c.want)
		}
	}
}

func TestIPStoreAddress(t *testing.T) {
	plain := ipStoreTestAddr(1)
	for _, ip := range []netip.Addr{plain, netip.AddrFrom16(plain.As16())} {
		if got, err := ipStoreAddress(ip); err != nil || got != plain {
			t.Error("공개 IPv4를 같은 값으로 정규화하지 않음")
		}
	}
	if got, err := ipStoreAddress(ipStoreTestAddr6); err != nil || got != ipStoreTestAddr6 {
		t.Error("공개 IPv6를 받지 않음")
	}
	for i, text := range []string{
		"0.0.0.0", "0.1.2.3", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.0.1", "172.16.0.1", "192.0.2.1",
		"192.168.0.1", "198.18.0.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::ffff:10.0.0.1",
		"::", "::1", "fc00::1", "fe80::1", "ff02::1", "64:ff9b::1", "2001:db8::1", "2002::1", "3fff::1", "2400::1%eth0",
	} {
		if _, err := ipStoreAddress(netip.MustParseAddr(text)); err != errIPStoreAddress {
			t.Errorf("공개 주소가 아닌 %d번 사례를 받음", i)
		}
	}
	if _, err := ipStoreAddress(netip.Addr{}); err != errIPStoreAddress {
		t.Error("빈 주소를 받음")
	}
}

func TestIPStoreJSON(t *testing.T) {
	got, err := json.Marshal(ipSnapshot{Site: "a", Revision: 2, Entries: []ipEntry{{IP: "x", Until: 3, WAF: true}}})
	if err != nil || string(got) != `{"site":"a","revision":2,"entries":[{"ip":"x","until":3}]}` {
		t.Error("목록의 JSON 형식이 다름")
	}
}

func TestIPStoreOpenNeedsEnvironment(t *testing.T) {
	for _, missing := range []string{"PGHOST", "PGUSER", "PGDATABASE"} {
		t.Run(missing, func(t *testing.T) {
			for _, name := range []string{"PGHOST", "PGUSER", "PGDATABASE"} {
				t.Setenv(name, "/tmp/gateman-none")
			}
			t.Setenv(missing, "")
			if s, err := openIPStore(t.Context(), "a.example.invalid"); s != nil || err != errIPStoreOpen {
				t.Error("접속 환경 변수가 없는데 열림")
			}
		})
	}
}

// 설정만 해석하고 접속하지 않는다.
func TestIPStoreConfigNeedsVerifiedTLS(t *testing.T) {
	const remote = "db.example.invalid"
	for i, c := range []struct {
		host, mode string
		want       bool
	}{
		{remote, "verify-full", true},
		{remote + ",db2.example.invalid", "verify-full", true},
		{remote, "", false},
		{remote, "disable", false},
		{remote, "allow", false},
		{remote, "prefer", false},
		{remote, "require", false},
		{remote, "verify-ca", false},
		{"127.0.0.1", "disable", false},
		{"/tmp/gateman-none," + remote, "disable", false},
		{"/tmp/gateman-none", "", true},
		{"/tmp/gateman-none", "disable", true},
		{"/tmp/../run/gateman-none", "", false},
		{"/run/gateman-none", "", false},
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			// 실행 환경의 접속 설정과 비밀번호 파일을 읽지 않게 한다.
			for _, name := range []string{"PGPORT", "PGPASSWORD", "PGSERVICE", "PGSSLCERT", "PGSSLKEY", "PGSSLROOTCERT"} {
				t.Setenv(name, "")
			}
			t.Setenv("PGPASSFILE", filepath.Join(t.TempDir(), "none"))
			t.Setenv("PGUSER", "gate_test")
			t.Setenv("PGDATABASE", "gate_test")
			t.Setenv("PGHOST", c.host)
			t.Setenv("PGSSLMODE", c.mode)
			config, err := ipStoreConfig()
			if c.want && (config == nil || err != nil) {
				t.Error("허용할 연결 설정을 거절함")
			}
			if !c.want && (config != nil || err != errIPStoreOpen) {
				t.Error("서버를 검증하지 않는 연결 설정을 고정 오류로 거절하지 않음")
			}
		})
	}
}

func TestIPStoreTransient(t *testing.T) {
	dial := func(err error) error {
		return fmt.Errorf("dial error: %w", &net.OpError{Op: "dial", Net: "tcp", Err: err})
	}
	refused := dial(os.NewSyscallError("connect", syscall.ECONNREFUSED))
	untrusted := &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"연결 거절", refused, true},
		{"경로 없음", dial(os.NewSyscallError("connect", syscall.EHOSTUNREACH)), true},
		{"연결 기한 초과", dial(context.DeadlineExceeded), true},
		{"읽기 기한 초과", dial(os.ErrDeadlineExceeded), true},
		{"DNS 일시 실패", &net.DNSError{IsTemporary: true}, true},
		{"DNS 기한 초과", &net.DNSError{IsTimeout: true}, true},
		{"모든 주소가 일시 실패", errors.Join(refused, dial(syscall.ENETUNREACH)), true},
		{"없음", nil, false},
		{"없는 이름", &net.DNSError{IsNotFound: true}, false},
		{"취소", dial(context.Canceled), false},
		{"소켓 파일 없음", dial(syscall.ENOENT), false},
		{"소켓 권한", dial(syscall.EACCES), false},
		{"인증서 검증", fmt.Errorf("tls error: %w", untrusted), false},
		{"서버 이름", x509.HostnameError{Certificate: &x509.Certificate{}, Host: "a"}, false},
		{"서버의 TLS 거절", &net.OpError{Op: "remote error", Err: tls.AlertError(42)}, false},
		{"일부 주소만 일시 실패", errors.Join(refused, untrusted), false},
		{"서버 기동 중", &pgconn.PgError{Code: "57P03"}, true},
		{"연결 수 초과", &pgconn.PgError{Code: "53300"}, false},
		{"비밀번호", &pgconn.PgError{Code: "28P01"}, false},
		{"권한", &pgconn.PgError{Code: "42501"}, false},
		{"없는 DB", &pgconn.PgError{Code: "3D000"}, false},
		{"schema", &pgconn.PgError{Code: "42P01"}, false},
		{"모르는 오류", errors.New("x"), false},
	} {
		if got := ipStoreTransient(c.err); got != c.want {
			t.Errorf("%s: %v, 기대 %v", c.name, got, c.want)
		}
	}
}

func TestIPStorePingRetry(t *testing.T) {
	ms := func(all ...int) (times []time.Duration) {
		for _, n := range all {
			times = append(times, time.Duration(n)*time.Millisecond)
		}
		return times
	}
	for _, c := range []struct {
		name   string
		cancel time.Duration           // 0이 아니면 이때 상위 컨텍스트를 취소한다.
		result func(attempt int) error // 1부터 센다.
		want   []time.Duration         // 시도한 시각
		end    time.Duration
		ok     bool
	}{
		{"첫 성공", 0, func(int) error { return nil }, ms(0), 0, true},
		{"일시 실패 뒤 성공", 0, func(n int) error {
			if n < 4 {
				return syscall.ECONNREFUSED
			}
			return nil
		}, ms(0, 250, 750, 1750), 1750 * time.Millisecond, true},
		{"계속 실패", 0, func(int) error { return syscall.ECONNREFUSED },
			ms(0, 250, 750, 1750, 3750, 5750, 7750, 9750, 11750), ipStoreBoot, false},
		{"영구 실패", 0, func(int) error { return &pgconn.PgError{Code: "28P01"} }, ms(0), 0, false},
		{"일시 실패 뒤 영구 실패", 0, func(n int) error {
			if n == 1 {
				return syscall.ECONNREFUSED
			}
			return x509.UnknownAuthorityError{}
		}, ms(0, 250), 250 * time.Millisecond, false},
		{"대기 중 취소", time.Second, func(int) error { return syscall.ECONNREFUSED }, ms(0, 250, 750), time.Second, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if c.cancel != 0 {
					time.AfterFunc(c.cancel, cancel)
				}
				start := time.Now()
				var times []time.Duration
				err := ipStorePing(ctx, func(context.Context) error {
					times = append(times, time.Since(start))
					return c.result(len(times))
				})
				if (c.ok && err != nil) || (!c.ok && err != errIPStoreOpen) {
					t.Error("결과가 성공 또는 고정 오류가 아님")
				}
				if !reflect.DeepEqual(times, c.want) || time.Since(start) != c.end {
					t.Errorf("시도 %v, 종료 %v; 기대 %v, %v", times, time.Since(start), c.want, c.end)
				}
			})
		})
	}
}

// 응답이 없는 연결도 부팅 기한이나 상위 취소에서 멈춘다.
func TestIPStorePingHang(t *testing.T) {
	for _, limit := range []time.Duration{time.Second, time.Minute} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), limit)
			defer cancel()
			start, calls := time.Now(), 0
			err := ipStorePing(ctx, func(ctx context.Context) error {
				calls++
				<-ctx.Done()
				return ctx.Err()
			})
			if err != errIPStoreOpen || calls != 1 || time.Since(start) != min(limit, ipStoreBoot) {
				t.Errorf("상위 기한 %v: %d번 시도하고 %v 뒤에 끝남", limit, calls, time.Since(start))
			}
		})
	}
}

// 드라이버가 감싼 오류로도 구분한다. 가짜 연결 함수만 쓰고 접속하지 않는다.
func TestIPStoreOpenRetriesDial(t *testing.T) {
	for _, name := range []string{"PGPORT", "PGPASSWORD", "PGSERVICE", "PGSSLCERT", "PGSSLKEY", "PGSSLROOTCERT"} {
		t.Setenv(name, "")
	}
	t.Setenv("PGPASSFILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("PGHOST", "/tmp/gateman-none")
	t.Setenv("PGUSER", "gate_test")
	t.Setenv("PGDATABASE", "gate_test")
	t.Setenv("PGSSLMODE", "disable")
	config, err := ipStoreConfig()
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	config.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			return nil, &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
		}
		return nil, x509.UnknownAuthorityError{}
	}
	if s, err := newIPStore(t.Context(), "a.example.invalid", config); s != nil || err != errIPStoreOpen {
		t.Error("연결하지 못했는데 고정 오류로 실패하지 않음")
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("%d번 연결함, 기대 2번", n)
	}
}

// Bastion용 조회는 WAF 대상 여부만 빼고 snapshot과 같다.
func TestIPStoreLedger(t *testing.T) {
	clock := ipStoreTestClock()
	s := ipStoreTestOpen(t, ipStoreTestSite(t), clock)
	for _, duration := range []int64{60, 120, 240, 480, 960} {
		ipStoreTestViolate(t, s, ipStoreTestAddr(1), true)
		clock.Add(duration)
	}
	ipStoreTestViolate(t, s, ipStoreTestAddr(1), true) // 32분 단계
	want := ipStoreTestSnapshot(t, s, 7, 1)
	if !want.Entries[0].WAF {
		t.Fatal("WAF 대상 단계가 아님")
	}
	want.Entries[0].WAF = false
	if got, err := s.ledger(t.Context()); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("Bastion용 목록이 장부와 다름")
	}
}

func TestIPStoreOpenNeedsSchema(t *testing.T) {
	site := ipStoreTestSite(t)
	config, err := ipStoreConfig()
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.RuntimeParams["search_path"] = "pg_temp" // 준비한 테이블이 보이지 않는 상태
	if s, err := newIPStore(t.Context(), site, config); s != nil || err != errIPStoreOpen {
		t.Error("schema가 없는데 열림")
	}
	for _, bad := range []string{"", strings.Repeat("a", 254)} {
		if s, err := openIPStore(t.Context(), bad); s != nil || err != errIPStoreOpen {
			t.Error("잘못된 사이트로 열림")
		}
	}
}

func TestIPStoreLadder(t *testing.T) {
	site, clock, ip := ipStoreTestSite(t), ipStoreTestClock(), ipStoreTestAddr(1)
	s := ipStoreTestOpen(t, site, clock)
	ipStoreTestBlocked(t, s, ip, false)
	ipStoreTestSnapshot(t, s, 1, 0)

	revision := int64(1)
	for _, duration := range []int64{60, 120, 240, 480, 960, 1920, 3840, 7680, 15360, 30720, 61440, 86400, 86400} {
		until := clock.Load() + duration
		ipStoreTestViolate(t, s, ip, true)
		revision++ // 직전 차단의 만료와 새 차단은 한 번에 반영된다.
		first := ipStoreTestSnapshot(t, s, revision, 1)
		if first.Entries[0].Until != until || first.Entries[0].WAF != (duration >= 1920) {
			t.Fatalf("%d초 단계의 만료 시각 또는 WAF 대상 여부가 다름", duration)
		}

		clock.Store(until - 1)
		ipStoreTestBlocked(t, s, ip, true)
		for range 5 {
			ipStoreTestViolate(t, s, ip, false)
		}
		// 남은 시간이 1초여도 단계, 만료, WAF 대상 여부는 그대로다.
		if !reflect.DeepEqual(ipStoreTestSnapshot(t, s, revision, 1), first) {
			t.Fatalf("%d초 단계가 차단 중에 바뀜", duration)
		}

		clock.Store(until)
		ipStoreTestBlocked(t, s, ip, false)
	}

	// 만료 후 24시간 직전까지는 단계를 유지하고, 24시간이 되면 초기화한다.
	clock.Add(86399)
	ipStoreTestViolate(t, s, ip, true)
	revision++
	if ipStoreTestSnapshot(t, s, revision, 1).Entries[0].Until != clock.Load()+86400 {
		t.Fatal("초기화 시각 전에 단계가 초기화됨")
	}
	clock.Add(86400 + 86400)
	ipStoreTestViolate(t, s, ip, true)
	revision++
	if ipStoreTestSnapshot(t, s, revision, 1).Entries[0].Until != clock.Load()+60 {
		t.Fatal("초기화 시각에 1분으로 돌아가지 않음")
	}
}

func TestIPStoreSeparation(t *testing.T) {
	clock := ipStoreTestClock()
	a := ipStoreTestOpen(t, ipStoreTestSite(t), clock)
	b := ipStoreTestOpen(t, ipStoreTestSite(t), clock)

	// 숫자 순서와 문자열 순서가 다른 주소를 거꾸로 넣는다.
	order := []netip.Addr{ipStoreTestAddr(9), ipStoreTestAddr(10), ipStoreTestAddr6}
	for i := len(order) - 1; i >= 0; i-- {
		ipStoreTestViolate(t, a, order[i], true)
	}
	for i, entry := range ipStoreTestSnapshot(t, a, 4, 3).Entries {
		if entry.IP != order[i].String() {
			t.Fatal("목록이 IP 오름차순이 아님")
		}
	}
	ipStoreTestBlocked(t, a, ipStoreTestAddr(11), false)
	ipStoreTestBlocked(t, a, netip.AddrFrom16(order[0].As16()), true)
	ipStoreTestViolate(t, a, netip.AddrFrom16(order[0].As16()), false)

	ipStoreTestBlocked(t, b, order[0], false)
	ipStoreTestSnapshot(t, b, 1, 0)
	ipStoreTestViolate(t, b, order[0], true)
	ipStoreTestSnapshot(t, b, 2, 1)
	ipStoreTestSnapshot(t, a, 4, 3)

	private := netip.MustParseAddr("10.0.0.1")
	if _, err := a.blocked(t.Context(), private); err != errIPStoreAddress {
		t.Error("사설 주소를 조회함")
	}
	if _, err := a.violate(t.Context(), private); err != errIPStoreAddress {
		t.Error("사설 주소를 기록함")
	}
	if _, err := a.release(t.Context(), private, 1); err != errIPStoreAddress {
		t.Error("사설 주소를 해제함")
	}
}

func TestIPStoreConcurrentPods(t *testing.T) {
	site, clock, ip := ipStoreTestSite(t), ipStoreTestClock(), ipStoreTestAddr(1)
	pods := []*ipStore{ipStoreTestOpen(t, site, clock), ipStoreTestOpen(t, site, clock)}
	together := func(address func(i int) netip.Addr) int64 {
		var added, failed atomic.Int64
		var group sync.WaitGroup
		for i := range 16 {
			group.Go(func() {
				got, err := pods[i%len(pods)].violate(t.Context(), address(i))
				if err != nil {
					failed.Add(1)
				}
				if got {
					added.Add(1)
				}
			})
		}
		group.Wait()
		if failed.Load() != 0 {
			t.Fatalf("동시 위반 %d건 실패", failed.Load())
		}
		return added.Load()
	}

	for i, duration := range []int64{60, 120, 240} {
		if n := together(func(int) netip.Addr { return ip }); n != 1 {
			t.Fatalf("동시 위반으로 %d번 승격함", n)
		}
		until := clock.Load() + duration
		for _, pod := range pods {
			if ipStoreTestSnapshot(t, pod, int64(i+2), 1).Entries[0].Until != until {
				t.Fatal("동시 위반이 한 단계만 오르지 않음")
			}
		}
		clock.Store(until)
	}

	if n := together(func(i int) netip.Addr { return ipStoreTestAddr(byte(100 + i)) }); n != 16 {
		t.Fatalf("서로 다른 IP 16개 중 %d개만 차단함", n)
	}
	// 첫 변경이 앞선 차단의 만료를 함께 반영한다.
	ipStoreTestSnapshot(t, pods[0], 4+16, 16)
}

func TestIPStoreRestart(t *testing.T) {
	site, clock, ip := ipStoreTestSite(t), ipStoreTestClock(), ipStoreTestAddr(1)
	s := ipStoreTestOpen(t, site, clock)
	ipStoreTestViolate(t, s, ip, true)
	before := ipStoreTestSnapshot(t, s, 2, 1)
	s.close()
	if _, err := s.blocked(t.Context(), ip); err != errIPStoreFailed {
		t.Fatal("닫은 장부의 오류가 고정 오류가 아님")
	}

	s = ipStoreTestOpen(t, site, clock)
	ipStoreTestBlocked(t, s, ip, true)
	if !reflect.DeepEqual(ipStoreTestSnapshot(t, s, 2, 1), before) {
		t.Fatal("재시작 뒤 목록이 바뀜")
	}
	s.close()

	// 멈춘 동안 만료돼도 단계는 남는다.
	clock.Add(60)
	s = ipStoreTestOpen(t, site, clock)
	ipStoreTestBlocked(t, s, ip, false)
	ipStoreTestSnapshot(t, s, 3, 0)
	ipStoreTestViolate(t, s, ip, true)
	if ipStoreTestSnapshot(t, s, 4, 1).Entries[0].Until != clock.Load()+120 {
		t.Fatal("재시작 뒤 단계를 잃음")
	}
}

func TestIPStoreExpiry(t *testing.T) {
	site, clock := ipStoreTestSite(t), ipStoreTestClock()
	s := ipStoreTestOpen(t, site, clock)
	ipStoreTestViolate(t, s, ipStoreTestAddr(1), true)
	clock.Add(30)
	ipStoreTestViolate(t, s, ipStoreTestAddr(2), true)

	clock.Add(30) // 첫 IP만 만료
	left := ipStoreTestSnapshot(t, s, 4, 1)
	if left.Entries[0].IP != ipStoreTestAddr(2).String() {
		t.Fatal("만료되지 않은 항목이 빠짐")
	}
	// 차단 중인 IP의 위반도 다른 IP의 만료를 잃지 않는다.
	ipStoreTestViolate(t, s, ipStoreTestAddr(2), false)
	if !reflect.DeepEqual(ipStoreTestSnapshot(t, s, 4, 1), left) {
		t.Fatal("같은 세대의 목록이 바뀜")
	}

	clock.Add(30)
	empty := ipStoreTestSnapshot(t, s, 5, 0)
	if data, err := json.Marshal(empty); err != nil || !strings.HasSuffix(string(data), `"entries":[]}`) {
		t.Fatal("빈 목록이 []가 아님")
	}
	ipStoreTestSnapshot(t, s, 5, 0)

	count := func() (n int) {
		t.Helper()
		if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM ip_blocks WHERE site = $1`, site).Scan(&n); err != nil {
			t.Fatal("기록 수를 읽지 못함")
		}
		return n
	}
	if count() != 2 {
		t.Fatal("단계를 정할 기록이 남지 않음")
	}
	clock.Store(ipStoreTestStart + 60 + 86400) // 첫 IP의 기록만 초기화 시각에 이름
	ipStoreTestSnapshot(t, s, 5, 0)            // 숨은 기록을 지워도 목록은 그대로다.
	if count() != 1 {
		t.Fatal("오래된 기록만 정리하지 않음")
	}
}

func TestIPStoreRelease(t *testing.T) {
	site, clock, ip := ipStoreTestSite(t), ipStoreTestClock(), ipStoreTestAddr(1)
	s := ipStoreTestOpen(t, site, clock)
	ipStoreTestViolate(t, s, ip, true)                 // 세대 2
	ipStoreTestViolate(t, s, ipStoreTestAddr(2), true) // 세대 3
	ipStoreTestRelease(t, s, ip, 0, false)
	ipStoreTestRelease(t, s, ip, 4, false) // 아직 없는 세대
	ipStoreTestRelease(t, s, ipStoreTestAddr(2), 2, false)
	ipStoreTestRelease(t, s, ipStoreTestAddr(3), 3, false)
	ipStoreTestSnapshot(t, s, 3, 2)

	clock.Add(10)
	ipStoreTestRelease(t, s, ip, 3, true) // 두 차단이 모두 있던 목록으로 승인
	ipStoreTestBlocked(t, s, ip, false)
	ipStoreTestBlocked(t, s, ipStoreTestAddr(2), true)
	ipStoreTestSnapshot(t, s, 4, 1)
	ipStoreTestRelease(t, s, ip, 4, false)
	ipStoreTestSnapshot(t, s, 4, 1)

	// 단계는 남고, 예전 승인은 새 차단을 풀지 못한다.
	ipStoreTestViolate(t, s, ip, true) // 세대 5
	if ipStoreTestSnapshot(t, s, 5, 2).Entries[0].Until != clock.Load()+120 {
		t.Fatal("해제가 위반 단계를 지움")
	}
	ipStoreTestRelease(t, s, ip, 3, false)
	ipStoreTestRelease(t, s, ip, 4, false)
	ipStoreTestBlocked(t, s, ip, true)

	clock.Add(120) // 이미 만료된 차단은 해제한 것으로 세지 않는다.
	ipStoreTestRelease(t, s, ip, 5, false)
	ipStoreTestSnapshot(t, s, 6, 0)
}

func TestIPStoreFailureRetry(t *testing.T) {
	site, clock, ip := ipStoreTestSite(t), ipStoreTestClock(), ipStoreTestAddr(1)
	s := ipStoreTestOpen(t, site, clock)

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := s.violate(cancelled, ip); got || err != errIPStoreFailed {
		t.Fatal("취소된 위반 기록이 고정 오류로 실패하지 않음")
	}
	if got, err := s.blocked(cancelled, ip); got || err != errIPStoreFailed {
		t.Fatal("취소된 조회가 고정 오류로 실패하지 않음")
	}
	if _, err := s.snapshot(cancelled); err != errIPStoreFailed {
		t.Fatal("취소된 목록 조회가 고정 오류로 실패하지 않음")
	}

	// 다른 파드가 사이트 행을 쥔 동안 기한이 지나면 아무것도 남기지 않는다.
	tx, err := s.pool.Begin(t.Context())
	if err != nil {
		t.Fatal("잠금용 트랜잭션을 열지 못함")
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(t.Context(), `SELECT revision FROM ip_sites WHERE site = $1 FOR UPDATE`, site); err != nil {
		t.Fatal("사이트 행을 잠그지 못함")
	}
	short, stop := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer stop()
	if got, err := s.violate(short, ip); got || err != errIPStoreFailed {
		t.Fatal("잠금을 얻지 못한 위반 기록이 고정 오류로 실패하지 않음")
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal("잠금을 풀지 못함")
	}
	ipStoreTestSnapshot(t, s, 1, 0)

	ipStoreTestViolate(t, s, ip, true)
	ipStoreTestSnapshot(t, s, 2, 1)
}

func TestIPStoreCapacity(t *testing.T) {
	site, clock := ipStoreTestSite(t), ipStoreTestClock()
	s := ipStoreTestOpen(t, site, clock)
	if s.limit != 10000 {
		t.Fatal("기본 용량이 다름")
	}
	s.limit = 2
	ipStoreTestViolate(t, s, ipStoreTestAddr(1), true)
	ipStoreTestViolate(t, s, ipStoreTestAddr(2), true)
	if got, err := s.violate(t.Context(), ipStoreTestAddr(3)); got || !errors.Is(err, errIPStoreFull) {
		t.Fatal("용량을 넘겨 차단함")
	}
	ipStoreTestViolate(t, s, ipStoreTestAddr(1), false)
	ipStoreTestSnapshot(t, s, 3, 2)

	clock.Add(60) // 만료된 기록은 용량을 차지하지 않는다.
	ipStoreTestViolate(t, s, ipStoreTestAddr(3), true)
	ipStoreTestSnapshot(t, s, 4, 1)
}

func TestIPStoreDatabaseClock(t *testing.T) {
	s := ipStoreTestOpen(t, ipStoreTestSite(t), nil)
	read := func() (now int64) {
		t.Helper()
		if err := s.pool.QueryRow(t.Context(), `SELECT `+ipStoreClock).Scan(&now); err != nil {
			t.Fatal("DB 시각을 읽지 못함")
		}
		return now
	}
	before := read()
	ipStoreTestViolate(t, s, ipStoreTestAddr(1), true)
	after := read()
	ipStoreTestBlocked(t, s, ipStoreTestAddr(1), true)
	if until := ipStoreTestSnapshot(t, s, 2, 1).Entries[0].Until; until < before+60 || until > after+60 {
		t.Fatal("DB 시각을 기준으로 차단하지 않음")
	}
}
