package gateman

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	tm "github.com/tangine/tangine/go/pkg/tangine"
)

const (
	serveConfigDir = "/etc/gateman"
	serveTLSDir    = "/run/gateman/tls"

	serveHTTPSAddress = ":8444"
	serveRelayAddress = ":8443" // 통문의 상호 TLS 원문 전달 전용

	// 파드의 메모리 상한 128MiB 안에서 동시에 메모리에 올릴 본문 수. 원문만 세면 최대 4MiB와 2MiB다.
	serveSmallBodies = 64 // inspectBodyLimit까지
	serveLargeBodies = 2  // 통문의 JSON, inspectTongmunLimit까지

	serveModeTongmun = "tongmun"
	serveModeWebsite = "website"
	serveModeRemote  = "remote"

	serveTongmunHost     = "jw.tongmun.com"
	serveTongmunUpstream = "https://tongmun-https.tongmun.svc:8444"
	serveTongmunRelay    = "tongmun.tongmun.svc:8443"
)

// 파일 이름, 설정 값, 원래 오류를 담지 않는다.
var (
	errServeContext = errors.New("gateman: 실행 맥락 없음")
	errServeConfig  = errors.New("gateman: 진입점 설정 오류")
	errServePolicy  = errors.New("gateman: 정책 파일을 읽을 수 없음")
	errServeTLS     = errors.New("gateman: 인증서·키·신뢰 루트 오류")
	errServeListen  = errors.New("gateman: 리스너를 열 수 없음")
	errServeStopped = errors.New("gateman: 진입점이 예기치 않게 멈춤")
)

const serveLabel = `[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?`

var (
	serveHost    = regexp.MustCompile(`^(?:` + serveLabel + `\.)+[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
	serveService = regexp.MustCompile(`^https://` + serveLabel + `\.(` + serveLabel + `)\.svc:([1-9][0-9]{0,4})$`)
)

// Serve는 설정한 진입점 하나를 열고 SIGTERM이나 맥락 취소까지 중계한다.
func Serve(ctx tm.Context, _ tm.Backing) error {
	parent, ok := ctx.(context.Context) // 용골 CLI가 넘기는 맥락은 context.Context를 품는다.
	if !ok {
		return errServeContext
	}
	run, stop := signal.NotifyContext(parent, syscall.SIGTERM)
	defer stop()
	if handled, err := serveBastion(run, serveConfigDir, serveTLSDir); handled {
		return err
	}
	e, err := loadServe(serveConfigDir, serveTLSDir)
	if err != nil {
		return err
	}
	return e.serveGuarded(run)
}

func (e *servedEntry) serveGuarded(run context.Context) error {
	var err error
	var guard *ipGuard
	if e.remote {
		guard, err = openPrivateGuard(run, serveConfigDir, e.cert.Leaf, e.roots, e.site)
	} else if e.private {
		guard, err = openPrivateGuard(run, serveTLSDir, e.cert.Leaf, e.roots, privateService)
	} else {
		guard, err = openIPGuard(run, serveConfigDir, serveTLSDir, e.site)
	}
	if err != nil {
		return err
	}
	defer guard.close()
	if err := e.requireGuard(guard); err != nil {
		return err
	}
	e.observer.guard = guard
	if e.guarded() {
		e.observer.registration, err = loadRegistration(e.observer.contract, "/run/gateman/trman")
		if err != nil {
			return err
		}
	}
	return e.run(run, func(address string) (net.Listener, error) { return net.Listen("tcp", address) })
}

type serveConfig struct {
	mode, host, upstream, policy string
}

// parseServeConfig는 네 키가 모두 있고 대상이 허용 범위인 설정만 받는다.
func parseServeConfig(data []byte) (serveConfig, error) {
	var c serveConfig
	value, issue := decodeBody(data)
	fields, ok := value.(map[string]any)
	if issue != contractOK || !ok || len(fields) != 4 {
		return serveConfig{}, errServeConfig
	}
	for name, to := range map[string]*string{
		"mode": &c.mode, "host": &c.host, "upstream": &c.upstream, "policy": &c.policy,
	} {
		if *to, ok = fields[name].(string); !ok {
			return serveConfig{}, errServeConfig
		}
	}
	want := c.mode
	if want == serveModePrivate || want == serveModeRemote {
		want = serveModeTongmun
	}
	if c.policy != want || !c.allowed() {
		return serveConfig{}, errServeConfig
	}
	return c, nil
}

func (c serveConfig) allowed() bool {
	switch c.mode {
	case serveModeTongmun:
		return c.host == serveTongmunHost && c.upstream == serveTongmunUpstream
	case serveModePrivate:
		return c.host == servePrivateHost && c.upstream == serveTongmunUpstream
	case serveModeRemote:
		return serveExternal(c.host) && !strings.HasSuffix(c.host, ".invalid") && c.upstream == serveTongmunUpstream
	case serveModeWebsite:
		return c.host != serveTongmunHost && serveExternal(c.host) && serveWebsite(c.upstream)
	}
	return false
}

// serveExternal은 포트가 없는 소문자 DNS 이름만 받고 IP와 내부 이름을 거절한다.
func serveExternal(host string) bool {
	if len(host) > 253 || !serveHost.MatchString(host) {
		return false
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	return last != "svc" && last != "local" && last != "localhost"
}

// serveWebsite는 <service>.<namespace>.svc:port만 받는다. GateMan 자신과 통문은 대상이 될 수 없다.
func serveWebsite(upstream string) bool {
	found := serveService.FindStringSubmatch(upstream)
	if found == nil || found[1] == "gateman" || found[1] == "tongmun" {
		return false
	}
	port, err := strconv.Atoi(found[2])
	return err == nil && port <= 65535
}

// servedEntry는 검증을 마쳐 리스너만 열면 되는 진입점이다.
type servedEntry struct {
	local    *localGate
	private  bool
	remote   bool
	roots    *x509.CertPool
	cert     tls.Certificate
	handler  http.Handler
	observer *entryObserver // handler가 관찰을 맡기는 집계. nil이면 보고하지 않는다.
	relay    string         // 비어 있으면 원문 전달 리스너를 열지 않는다.
	site     string         // 검증한 설정의 host. IP 방어의 사이트 구분에 쓴다.
}

func (e *servedEntry) guarded() bool { return e.private || e.remote || e.relay != "" }

// loadServe는 설정, 정책, 인증서를 모두 검증한다. 리스너는 열지 않는다.
func loadServe(configDir, tlsDir string) (*servedEntry, error) {
	data, err := os.ReadFile(filepath.Join(configDir, "entry.json"))
	if err != nil {
		return nil, errServeConfig
	}
	config, err := parseServeConfig(data)
	if err != nil {
		return nil, err
	}
	spec, err := os.ReadFile(filepath.Join(configDir, config.policy+".yaml"))
	if err != nil {
		return nil, errServePolicy
	}
	policy, err := compileContract(spec)
	if err != nil {
		return nil, err // 명세 내용이 없는 고정 오류다.
	}
	serverName := config.host
	if config.mode == serveModePrivate || config.mode == serveModeRemote {
		serverName = privateService
	}
	cert, roots, err := loadServeTLS(tlsDir, serverName)
	if err != nil {
		return nil, err
	}
	observer := newEntryObserver(policy)
	handler, err := serveProxy(config, roots, observer)
	if err != nil {
		return nil, err
	}
	e := &servedEntry{private: config.mode == serveModePrivate, remote: config.mode == serveModeRemote, roots: roots, cert: cert, handler: handler, observer: observer, site: config.host}
	if config.mode == serveModeTongmun {
		e.relay = serveTongmunRelay
	}
	return e, nil
}

// loadServeTLS는 지금 host의 서버 인증서로 쓸 수 있는 키 쌍과 원본 서비스의 신뢰 루트를 읽는다.
func loadServeTLS(dir, host string) (tls.Certificate, *x509.CertPool, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	if err != nil {
		return tls.Certificate{}, nil, errServeTLS
	}
	leaf, now := cert.Leaf, time.Now()
	if leaf == nil || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) || leaf.VerifyHostname(host) != nil ||
		!slices.ContainsFunc(leaf.ExtKeyUsage, func(u x509.ExtKeyUsage) bool {
			return u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny
		}) {
		return tls.Certificate{}, nil, errServeTLS
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return tls.Certificate{}, nil, errServeTLS
	}
	return cert, roots, nil
}

// serveProxy는 두 모드 모두 넘기기 전에 입력을 검사하는 프록시를 만든다.
func serveProxy(c serveConfig, roots *x509.CertPool, e *entryObserver) (http.Handler, error) {
	upstream, err := url.Parse(c.upstream)
	if err != nil {
		return nil, errServeConfig
	}
	tongmun, refuse, observe := c.mode == serveModeTongmun || c.mode == serveModePrivate || c.mode == serveModeRemote, proxyRefusal, e.observe
	if tongmun {
		// serveInspect가 명세 집행까지 통과시킨 요청만 observe에 닿는다.
		refuse, observe = tongmunRefusal, e.observeEnforced
	}
	return fixedProxy(c.host, upstream, roots, observe, refuse, serveInspect(e, tongmun))
}

// serveInspect는 요청을 검사해 집계하고, 본문 자리를 돌려주는 함수와 거절할 상태를 돌려준다. 상태 0은 통과다.
// 검사한 본문은 전달이 끝날 때까지 메모리에 남으므로 자리도 그때까지 쥔다.
// 자리를 기다리다 취소된 요청은 검사하지 않았으므로 세지 않는다. IP 방어가 먼저 거절한 요청도 같다.
// 입력 검사 집계는 IP 방어가 상태를 바꾸기 전의 결과를 센다.
func serveInspect(e *entryObserver, tongmun bool) func(*http.Request) (func(), int) {
	small, large := make(chan struct{}, serveSmallBodies), make(chan struct{}, serveLargeBodies)
	return func(r *http.Request) (release func(), decision int) {
		if g := e.guard; g != nil && g.audit != nil {
			defer func() {
				if g.audit(r.Context(), decision) != nil {
					g.failed.Add(1)
					decision = http.StatusServiceUnavailable
				}
			}()
		}
		release = func() {}
		addr, status := e.guard.before(r)
		if status != 0 {
			return release, status
		}
		allowHTML := e.contract.permittedHTML(r)
		if slots := serveBodySlots(r, tongmun, small, large); slots != nil {
			select {
			case slots <- struct{}{}:
				release = func() { <-slots }
			case <-r.Context().Done():
				return release, http.StatusServiceUnavailable
			}
		}
		result := evaluateInjection(r, tongmun, allowHTML)
		e.recordInjection(result)
		status = e.guard.after(r.Context(), addr, result)
		if status == 0 && tongmun {
			// 계약 위반은 IP 위반으로 올리지 않으므로 IP 방어 뒤에 집행한다.
			status = e.enforceContract(r, result.skipped)
		}
		return release, status
	}
}

// serveBodySlots는 본문을 메모리에 올릴 자리를 고른다. 본문이 없거나 그대로 흘려보낼 파일이면 nil이다.
// 큰 본문은 통문의 /v1/ JSON만 받지만, 검사기의 경로 판단과 어긋나지 않게 경로는 보지 않고 넓게 잡는다.
func serveBodySlots(r *http.Request, tongmun bool, small, large chan struct{}) chan struct{} {
	media, params := inspectMedia(r)
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 ||
		(tongmun && media == "application/octet-stream" && len(params) == 0 && inspectFile(r)) {
		return nil
	}
	if tongmun && media == "application/json" && (r.ContentLength < 0 || r.ContentLength > inspectBodyLimit) {
		return large
	}
	return small
}

// run은 리스너를 모두 연 뒤 중계한다. 하나라도 끝나면 나머지도 멈추고, 정리가 끝난 뒤 첫 오류를 돌려준다.
// IP 방어가 있는 통문은 준비 확인 리스너부터 열고, 방어가 준비된 뒤에 외부 리스너를 연다.
func (e *servedEntry) run(ctx context.Context, listen func(address string) (net.Listener, error)) error {
	var guard *ipGuard
	if e.observer != nil {
		guard = e.observer.guard
	}
	var ready func(context.Context) bool
	if guard != nil && e.guarded() {
		ready = guard.ready
	}
	return e.runGuarded(ctx, listen, guard, ready)
}

// runGuarded는 ready가 nil이면 준비를 기다리지 않고 준비 확인 리스너도 열지 않는다.
func (e *servedEntry) runGuarded(ctx context.Context, listen func(address string) (net.Listener, error),
	guard *ipGuard, ready func(context.Context) bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var opened []net.Listener
	defer func() {
		for _, listener := range opened {
			listener.Close()
		}
	}()
	open := func(address string) (net.Listener, error) {
		listener, err := listen(address)
		if err != nil {
			return nil, errServeListen
		}
		opened = append(opened, listener)
		return listener, nil
	}
	// entries는 외부 리스너를 모두 열고, 아직 시작하지 않은 중계 작업을 돌려준다.
	entries := func() ([]func() error, error) {
		address := serveHTTPSAddress
		if e.remote {
			// SSH 릴레이는 kubectl port-forward로 파드의 루프백에만 연결한다.
			address = "127.0.0.1:8444"
		}
		https, err := open(address)
		if err != nil {
			return nil, err
		}
		tasks := []func() error{func() error { return serveEntry(ctx, https, e.cert, e.handler, guard.secure) }}
		if e.relay != "" {
			raw, err := open(serveRelayAddress)
			if err != nil {
				return nil, err
			}
			tasks = append(tasks, func() error { return relayTLS(ctx, raw, e.relay) })
		}
		return tasks, nil
	}

	var tasks []func() error
	var probe net.Listener
	var err error
	if ready == nil {
		tasks, err = entries()
	} else {
		probe, err = open(readinessAddress)
	}
	if err != nil {
		return err
	}

	if e.observer != nil {
		// 종료 신호와 분리해, 남은 핸들러의 관찰까지 끝난 뒤 마지막 합계를 내게 한다.
		reporting, stop := context.WithCancel(context.WithoutCancel(ctx))
		reported := make(chan struct{})
		go func() {
			defer close(reported)
			e.observer.report(reporting, os.Stderr, time.Minute)
		}()
		defer func() {
			stop()
			<-reported
		}()
	}
	if guard != nil {
		// 마지막 합계보다 먼저 끝나도록 보고 뒤에 등록한다.
		guarded := make(chan struct{})
		go func() {
			defer close(guarded)
			guard.run(ctx)
		}()
		defer func() {
			cancel()
			<-guarded
		}()
	}

	results := make(chan error)
	running := 0
	start := func(task func() error) {
		running++
		go func() {
			err := task()
			if err == nil && ctx.Err() == nil {
				err = errServeStopped
			}
			cancel() // 준비를 기다리는 중이어도 바로 멈추게 한다.
			results <- err
		}()
	}
	var first error
	state := &readiness{check: ready}
	if e.local != nil {
		e.local.state.Store(state)
		defer e.local.state.Store(nil)
	}
	if ready != nil {
		start(func() error { return state.serve(ctx, probe) })
		if state.wait(ctx) {
			if tasks, first = entries(); first != nil {
				cancel()
			}
		}
	}
	for _, task := range tasks {
		start(task)
	}
	state.opened.Store(len(tasks) != 0)
	if len(tasks) != 0 && e.observer != nil && e.observer.registration != nil {
		start(func() error { return e.observer.registration.watch(ctx, state) })
	}
	for range running {
		if err := <-results; first == nil {
			first = err
		}
	}
	return first
}
