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

	serveTongmunHost     = "tm.parkjunwoo.com"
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
	guard, err := openIPGuard(run, serveConfigDir, serveTLSDir, e.site)
	if err != nil {
		return err
	}
	defer guard.close()
	e.observer.guard = guard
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
	if c.policy != c.mode || !c.allowed() {
		return serveConfig{}, errServeConfig
	}
	return c, nil
}

func (c serveConfig) allowed() bool {
	switch c.mode {
	case serveModeTongmun:
		return c.host == serveTongmunHost && c.upstream == serveTongmunUpstream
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
	cert     tls.Certificate
	handler  http.Handler
	observer *entryObserver // handler가 관찰을 맡기는 집계. nil이면 보고하지 않는다.
	relay    string         // 비어 있으면 원문 전달 리스너를 열지 않는다.
	site     string         // 검증한 설정의 host. IP 방어의 사이트 구분에 쓴다.
}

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
	cert, roots, err := loadServeTLS(tlsDir, config.host)
	if err != nil {
		return nil, err
	}
	observer := newEntryObserver(policy)
	handler, err := serveProxy(config, roots, observer)
	if err != nil {
		return nil, err
	}
	e := &servedEntry{cert: cert, handler: handler, observer: observer, site: config.host}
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
	tongmun, refuse := c.mode == serveModeTongmun, proxyRefusal
	if tongmun {
		refuse = tongmunRefusal
	}
	return fixedProxy(c.host, upstream, roots, e.observe, refuse, serveInspect(e, tongmun))
}

// serveInspect는 요청을 검사해 집계하고, 본문 자리를 돌려주는 함수와 거절할 상태를 돌려준다. 상태 0은 통과다.
// 검사한 본문은 전달이 끝날 때까지 메모리에 남으므로 자리도 그때까지 쥔다.
// 자리를 기다리다 취소된 요청은 검사하지 않았으므로 세지 않는다. IP 방어가 먼저 거절한 요청도 같다.
// 입력 검사 집계는 IP 방어가 상태를 바꾸기 전의 결과를 센다.
func serveInspect(e *entryObserver, tongmun bool) func(*http.Request) (func(), int) {
	small, large := make(chan struct{}, serveSmallBodies), make(chan struct{}, serveLargeBodies)
	return func(r *http.Request) (func(), int) {
		release := func() {}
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
		return release, e.guard.after(r.Context(), addr, result)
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
func (e *servedEntry) run(ctx context.Context, listen func(address string) (net.Listener, error)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	https, err := listen(serveHTTPSAddress)
	if err != nil {
		return errServeListen
	}
	defer https.Close()
	var guard *ipGuard
	if e.observer != nil {
		guard = e.observer.guard
	}
	tasks := []func() error{func() error { return serveEntry(ctx, https, e.cert, e.handler, guard.secure) }}
	if e.relay != "" {
		raw, err := listen(serveRelayAddress)
		if err != nil {
			return errServeListen
		}
		defer raw.Close()
		tasks = append(tasks, func() error { return relayTLS(ctx, raw, e.relay) })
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

	results := make(chan error, len(tasks))
	for _, task := range tasks {
		go func() { results <- task() }()
	}
	var first error
	for range tasks {
		err := <-results
		if err == nil && ctx.Err() == nil {
			err = errServeStopped
		}
		cancel()
		if first == nil {
			first = err
		}
	}
	return first
}
