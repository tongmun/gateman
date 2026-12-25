package gateman

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ipGuardSocket = "/run/gateman/sync/bastion.sock"
	// 장부가 멈춰도 요청이 끝없이 기다리지 않게 한다.
	ipGuardTimeout = 3 * time.Second
)

// 설정 값, 주소, 원래 오류를 담지 않는다.
var errIPGuardOpen = errors.New("gateman: IP 방어 장부나 동기화를 준비할 수 없음")

type ipGuardConfig struct {
	fingerprint string
	exclusions  []string
	v4, v6      ipSetRef
}

// parseIPGuardConfig는 다섯 키가 모두 있고 site가 인자와 같은 설정만 받는다.
// 지문과 CIDR의 형식은 newIPTrust가 검사한다.
func parseIPGuardConfig(data []byte, site string) (ipGuardConfig, error) {
	value, issue := decodeBody(data)
	fields, ok := value.(map[string]any)
	if issue != contractOK || !ok || len(fields) != 5 || site == "" || fields["site"] != site {
		return ipGuardConfig{}, errServeConfig
	}
	fingerprint, _ := fields["bastionCertSHA256"].(string)
	excluded, listed := fields["excludedCIDRs"].([]any)
	v4, ok4 := ipGuardSet(fields["wafIPv4"])
	v6, ok6 := ipGuardSet(fields["wafIPv6"])
	if fingerprint == "" || !listed || !ok4 || !ok6 || v4.Name == v6.Name || v4.ID == v6.ID {
		return ipGuardConfig{}, errServeConfig
	}
	c := ipGuardConfig{fingerprint: fingerprint, exclusions: make([]string, 0, len(excluded)), v4: v4, v6: v6}
	for _, item := range excluded {
		cidr, ok := item.(string)
		if !ok {
			return ipGuardConfig{}, errServeConfig
		}
		c.exclusions = append(c.exclusions, cidr)
	}
	return c, nil
}

func ipGuardSet(value any) (ipSetRef, bool) {
	fields, _ := value.(map[string]any)
	name, _ := fields["name"].(string)
	id, _ := fields["id"].(string)
	return ipSetRef{Name: name, ID: id}, len(fields) == 2 && name != "" && id != ""
}

// ipGuard는 신뢰 확인, 장부, 동기화를 요청 처리에 잇는다. nil이면 IP 방어를 쓰지 않는 진입점이다.
type ipGuard struct {
	audit      func(context.Context, int) error
	harden     func(*tls.Config)
	viewer     func(*http.Request) (netip.Addr, bool)
	isBlocked  func(context.Context, netip.Addr) (bool, error)
	violation  func(injectionResult) (bool, error)
	violate    func(context.Context, netip.Addr) (bool, error)
	syncRun    func(context.Context)
	syncWake   func()
	syncTotals func() (bastionOK, bastionErrors, wafOK, wafErrors uint64)
	closeStore func()

	// 아래 셋은 require가 함께 정한다. nil이면 준비 상태를 따지지 않는다.
	syncReady  func() bool
	syncAlarms func() (bastionStalled, bastionRecovered, wafStalled, wafRecovered uint64)
	checkStore func(context.Context) error

	closing                          sync.Once
	rejected, refused, added, failed atomic.Uint64
}

// openIPGuard는 통문이 아닌 사이트에 ip.json이 없을 때만 nil을 돌려준다. 읽을 수 없거나 틀린 설정은 오류다.
// 통문은 ip.json이 꼭 있어야 하고, 장부와 두 동기화가 준비되기 전에는 요청을 받지 않는다.
func openIPGuard(ctx context.Context, configDir, tlsDir, site string) (*ipGuard, error) {
	tongmun := site == serveTongmunHost
	data, err := os.ReadFile(filepath.Join(configDir, "ip.json"))
	if errors.Is(err, fs.ErrNotExist) && !tongmun {
		return nil, nil
	}
	if err != nil {
		return nil, errServeConfig
	}
	config, err := parseIPGuardConfig(data, site)
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(filepath.Join(tlsDir, "bastion-ca.crt"))
	if err != nil {
		return nil, errServeTLS
	}
	trust, err := newIPTrust(ca, config.fingerprint, config.exclusions)
	if err != nil {
		return nil, err // 입력값이 없는 고정 오류다.
	}
	store, err := openIPStore(ctx, site)
	if err != nil {
		return nil, errIPGuardOpen
	}
	waf, err := newIPWAF(ctx, config.v4, config.v6)
	if err != nil {
		store.close()
		return nil, errIPGuardOpen
	}
	worker := newIPSync(ipGuardSocket, store.snapshot, waf)
	worker.list = store.ledger // WAF 정책 오류가 Bastion 동기화를 막지 않게 한다.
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
	if tongmun { // 바스티온은 통문의 목록만 받으므로 다른 사이트에 요구하면 영영 준비되지 않는다.
		guard.require(worker, ipGuardLedger(store))
	}
	return guard, nil
}

// require는 요청을 받기 전에 동기화와 장부의 준비를 요구하게 한다. run과 요청 처리를 시작하기 전에만 부른다.
func (g *ipGuard) require(worker *ipSync, check func(context.Context) error) {
	g.syncReady, g.syncAlarms, g.checkStore = worker.ready, worker.alarms, check
}

// ipGuardLedger는 요청 처리에 쓰는 두 테이블을 지금 읽을 수 있는지 잠금 없이 확인한다.
func ipGuardLedger(s *ipStore) func(context.Context) error {
	return func(ctx context.Context) error {
		var revision int64
		var recorded bool
		if s.pool.QueryRow(ctx, `SELECT revision, EXISTS (SELECT 1 FROM ip_blocks WHERE site = $1) FROM ip_sites WHERE site = $1`, s.site).
			Scan(&revision, &recorded) != nil {
			return errIPStoreFailed
		}
		return nil
	}
}

// ready는 두 동기화가 최근에 성공했고 지금 장부를 읽을 수 있는지 본다. 결과를 저장하지 않아 복구하면 바로 참이 된다.
// nil이거나 require를 부르지 않은 가드는 준비를 따지지 않으므로 참이다.
func (g *ipGuard) ready(ctx context.Context) bool {
	if g == nil || g.syncReady == nil {
		return true
	}
	if !g.syncReady() {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, ipGuardTimeout)
	defer cancel()
	return g.checkStore(ctx) == nil
}

// run은 ctx가 끝날 때까지 동기화한다. 남은 핸들러가 장부를 쓸 수 있으므로 장부는 닫지 않는다.
func (g *ipGuard) run(ctx context.Context) {
	if g != nil {
		g.syncRun(ctx)
	}
}

// close는 장부를 한 번만 닫는다. run과 핸들러가 모두 끝난 뒤에 부른다.
func (g *ipGuard) close() {
	if g != nil {
		g.closing.Do(g.closeStore)
	}
}

func (g *ipGuard) secure(config *tls.Config) {
	if g != nil {
		g.harden(config)
	}
}

// before는 통과할 요청에만 주소를 돌려준다. 상태가 0이 아니면 주소가 비어 after가 장부에 올리지 않는다.
// 장부의 준비는 isBlocked의 조회 한 번으로 함께 확인하므로 ready를 부르지 않고 동기화 시각만 본다.
func (g *ipGuard) before(r *http.Request) (netip.Addr, int) {
	if g == nil {
		return netip.Addr{}, 0
	}
	addr, ok := g.viewer(r)
	if !ok || !addr.IsValid() {
		g.rejected.Add(1)
		return netip.Addr{}, http.StatusForbidden
	}
	if g.syncReady != nil && !g.syncReady() {
		g.failed.Add(1)
		return netip.Addr{}, http.StatusServiceUnavailable
	}
	ctx, cancel := context.WithTimeout(r.Context(), ipGuardTimeout)
	defer cancel()
	blocked, err := g.isBlocked(ctx, addr)
	if err != nil {
		g.failed.Add(1)
		return netip.Addr{}, http.StatusServiceUnavailable
	}
	if blocked {
		g.refused.Add(1)
		return netip.Addr{}, http.StatusTooManyRequests
	}
	return addr, 0
}

// after는 확정한 XSS·SQLi 위반을 장부에 올린다. 장부가 실패해도 검사 결과의 상태를 그대로 돌려준다.
func (g *ipGuard) after(ctx context.Context, addr netip.Addr, i injectionResult) int {
	if g == nil || !addr.IsValid() || i.status != http.StatusForbidden || !(i.xss || i.sqli) {
		return i.status
	}
	confirmed, err := g.violation(i)
	if err != nil {
		g.failed.Add(1)
		return i.status
	}
	if !confirmed {
		return i.status
	}
	// 요청자가 연결을 끊어 기록을 피하지 못하게 취소를 분리한다.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ipGuardTimeout)
	defer cancel()
	changed, err := g.violate(ctx, addr)
	if err != nil {
		g.failed.Add(1)
	} else if changed {
		g.added.Add(1)
		g.syncWake()
	}
	return i.status
}

// report는 누계를 한 줄 쓴다. 고정된 키와 정수만 쓰고, 주기는 부르는 쪽이 정한다.
func (g *ipGuard) report(w io.Writer) {
	if g == nil {
		return
	}
	bastionOK, bastionErrors, wafOK, wafErrors := g.syncTotals()
	alarms := ""
	if g.syncAlarms != nil {
		bastionStalled, bastionRecovered, wafStalled, wafRecovered := g.syncAlarms()
		alarms = fmt.Sprintf(" bastion_stalled=%d bastion_recovered=%d waf_stalled=%d waf_recovered=%d",
			bastionStalled, bastionRecovered, wafStalled, wafRecovered)
	}
	fmt.Fprintf(w, "ip_rejected=%d ip_blocked=%d ip_added=%d ip_errors=%d"+
		" bastion_ok=%d bastion_errors=%d waf_ok=%d waf_errors=%d%s\n",
		g.rejected.Load(), g.refused.Load(), g.added.Load(), g.failed.Load(),
		bastionOK, bastionErrors, wafOK, wafErrors, alarms)
}
