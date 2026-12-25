package gateman

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

var (
	errProxyConfig   = errors.New("gateman: 프록시 대상 설정 오류")
	errProxyResponse = errors.New("gateman: 허용하지 않는 프록시 응답")
)

const proxyDialTimeout = 10 * time.Second

// proxyTrusted는 내부 중계기만 붙일 수 있는 헤더다. 밑줄을 붙임표로 바꾼 소문자 이름과 대조한다.
var proxyTrusted = regexp.MustCompile(`^(` +
	`(x-)?forwarded.*|x-tongmun.*|x-gateman-.*|x-original.*|x-rewrite-url|x-envoy-.*|` +
	`x-real-ip|true-client-ip|cf-connecting-ip(v6)?|x-cluster-client-ip|cloudfront-viewer-.*|` +
	`client-cert.*|x-client-(ip|cert|verify|dn|subject|san|issuer|serial|fingerprint).*|(x-)?ssl-.*|x-amzn-mtls-.*|` +
	`(x-)?remote-.*|x-user.*|x-auth-(request|user).*|x-authenticated.*|x-identity.*|impersonate-.*|` +
	`x-goog-(iap|authenticated)-.*|x-amzn-oidc-.*|cf-access-.*|x-webauth-.*|tailscale-user-.*` +
	`)$`)

// proxyCredential은 관측에서 뺄 헤더와 쿼리 이름이다. Referer는 다른 주소의 쿼리를 담을 수 있어 함께 뺀다.
// WebSocket 하위 프로토콜 이름에 인증정보를 싣는 브라우저 앱도 있어 이것도 뺀다.
var proxyCredential = regexp.MustCompile(`authorization|cookie|token|secret|passw|pwd|credential|signature|session|^tongctl-setup$|` +
	`jwt|assertion|verifier|access-?key|key$|^(x-)?(auth|code|sig|sid|otp|pin)$|^referer$|^sec-websocket-protocol$`)

// tongmunSocket은 브라우저 알림 경로다. 서비스 이름은 통문 broker의 serviceName 규칙과 같다.
// tongctl이 쓰는 /ws는 들어가지 않는다. 그 경로는 keySocket이 따로 가린다.
var tongmunSocket = regexp.MustCompile(`^/ws/[a-z][a-z0-9-]{0,62}$`)

func proxyName(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// reverseProxy는 host로 온 요청만 고정된 upstream으로 넘긴다. upstream에도 검증한 host를 Host로 보낸다.
// observe는 넘기기 직전에 본문과 인증정보를 뺀 요청 사본을 받는다. 거절한 요청은 받지 않는다.
// 프로토콜 업그레이드는 모두 거절한다.
func reverseProxy(host string, upstream *url.URL, roots *x509.CertPool, observe func(*http.Request)) (http.Handler, error) {
	return fixedProxy(host, upstream, roots, observe, proxyRefusal, nil)
}

// tongmunProxy는 reverseProxy에 통문의 브라우저 알림 WebSocket과 tongctl의 /ws WebSocket만 더 허용한다.
// 쿠키와 API 키의 인증, 서비스 권한은 통문이 검사한다.
func tongmunProxy(host string, upstream *url.URL, roots *x509.CertPool, observe func(*http.Request)) (http.Handler, error) {
	return fixedProxy(host, upstream, roots, observe, tongmunRefusal, nil)
}

// fixedProxy는 두 프록시가 함께 쓰는 구성이다. refuse와 inspect가 모두 0을 돌려준 요청만 넘긴다.
// inspect는 refuse를 통과한 요청을 검사한다. 돌려준 함수는 거절이나 전달이 끝난 뒤 한 번 부른다.
// inspect가 nil이면 검사하지 않으므로 실제 진입점은 반드시 serveProxy로 만든다.
func fixedProxy(host string, upstream *url.URL, roots *x509.CertPool, observe func(*http.Request),
	refuse func(string, *http.Request) int, inspect func(*http.Request) (func(), int)) (http.Handler, error) {
	if host == "" || upstream == nil || roots == nil || observe == nil ||
		upstream.Scheme != "https" || upstream.Hostname() == "" || upstream.User != nil || upstream.Opaque != "" ||
		(upstream.Path != "" && upstream.Path != "/") || upstream.RawQuery != "" || upstream.ForceQuery ||
		upstream.Fragment != "" || proxyAuthority(upstream.Host) == proxyAuthority(host) {
		return nil, errProxyConfig
	}
	target := upstream.Host // 호출자가 나중에 URL을 바꿔도 대상은 그대로다.
	proxy := &httputil.ReverseProxy{
		Transport: &http.Transport{
			Proxy:               nil, // 프록시 환경변수를 읽지 않는다.
			DialContext:         (&net.Dialer{Timeout: proxyDialTimeout}).DialContext,
			TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
			TLSHandshakeTimeout: proxyDialTimeout,
			DisableCompression:  true,
			// 유휴 연결에 응답이 오면 net/http가 그 내용을 표준 로그에 남기므로 연결을 재사용하지 않는다.
			DisableKeepAlives: true,
		},
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
		Rewrite: func(p *httputil.ProxyRequest) {
			out := p.Out
			out.URL.Scheme, out.URL.Host, out.URL.User = "https", target, nil
			out.URL.RawQuery = p.In.URL.RawQuery // ReverseProxy가 정리하기 전의 원문
			out.Host = host
			out.Trailer = nil
			for name := range out.Header {
				if proxyTrusted.MatchString(proxyName(name)) {
					delete(out.Header, name)
				}
			}
			observe(proxyMeta(out))
			out.Header.Add("Via", "1.1 "+host)
		},
		ModifyResponse: func(r *http.Response) error {
			// refuse를 통과한 Upgrade 요청은 검증한 WebSocket뿐이다.
			if r.StatusCode == http.StatusSwitchingProtocols &&
				!(proxyWebSocket(r.Request.Header) && proxyWebSocket(r.Header)) {
				return errProxyResponse
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status := refuse(host, r); status != 0 {
			w.WriteHeader(status)
			return
		}
		if inspect != nil {
			release, status := inspect(r)
			defer release() // ReverseProxy가 panic으로 연결을 끊을 때도 돌려준다.
			if status != 0 {
				w.WriteHeader(status)
				return
			}
		}
		proxy.ServeHTTP(w, r)
	}), nil
}

// proxyAuthority는 https 기본 포트와 대소문자 차이를 없앤다.
func proxyAuthority(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ":443")
}

// proxyRefusal은 넘기지 않을 요청의 상태 코드를 돌려준다. 0이면 넘긴다.
func proxyRefusal(host string, r *http.Request) int {
	if status := proxyTargetRefusal(host, r); status != 0 {
		return status
	}
	if proxyUpgrading(r) {
		return http.StatusBadRequest
	}
	return 0
}

// tongmunRefusal은 같은 출처의 브라우저가 연 알림 WebSocket과 tongctl이 API 키로 연 /ws WebSocket이면
// 업그레이드를 허용한다.
func tongmunRefusal(host string, r *http.Request) int {
	if status := proxyTargetRefusal(host, r); status != 0 || !proxyUpgrading(r) {
		return status
	}
	if keySocket(r) {
		if !proxyKey(r.Header) {
			return http.StatusUnauthorized
		}
		return 0
	}
	if !browserSocket(r) {
		return http.StatusBadRequest
	}
	if origin := r.Header.Values("Origin"); len(origin) != 1 || origin[0] != "https://"+host {
		return http.StatusForbidden
	}
	return 0
}

// keySocket은 tongctl이 /ws로 보낸 올바른 WebSocket 핸드셰이크인지 본다.
// 원문 대상을 대조하므로 쿼리, 빈 ?, 인코딩한 경로, 끝 빗금은 들어가지 않는다.
// Origin이나 Cookie가 있으면 값이 비어 있어도 브라우저 요청으로 보고 받지 않는다.
func keySocket(r *http.Request) bool {
	return r.RequestURI == "/ws" && len(r.Header.Values("Origin")) == 0 && len(r.Header.Values("Cookie")) == 0 &&
		proxyHandshake(r)
}

// proxyKey는 Authorization이 통문 API 키 형식인지만 본다. 키가 유효한지는 통문이 판정한다.
// 통문과 같이 32바이트를 base64url 43자나 소문자 16진수 64자로 적은 두 형식만 받는다.
func proxyKey(header http.Header) bool {
	values := header.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	key, ok := strings.CutPrefix(values[0], "Bearer tmk1_")
	if !ok {
		return false
	}
	if len(key) == 64 {
		return strings.Trim(key, "0123456789abcdef") == "" // 다른 문자가 하나라도 있으면 남는다.
	}
	if len(key) != 43 { // 디코더가 줄바꿈을 건너뛰므로 길이도 따로 본다.
		return false
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(key)
	return err == nil && len(secret) == 32
}

// browserSocket은 알림 경로로 온 올바른 WebSocket 핸드셰이크인지 본다.
func browserSocket(r *http.Request) bool {
	return tongmunSocket.MatchString(r.URL.EscapedPath()) && proxyHandshake(r)
}

// proxyHandshake는 경로와 무관하게 HTTP/1.1 WebSocket 핸드셰이크의 형식을 본다.
func proxyHandshake(r *http.Request) bool {
	if r.Method != http.MethodGet || r.ProtoMajor != 1 || r.ProtoMinor != 1 ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 || !proxyWebSocket(r.Header) {
		return false
	}
	upgrade := false
	for _, option := range proxyConnection(r.Header) {
		switch option {
		case "upgrade":
			upgrade = true
		case "keep-alive":
		default:
			return false
		}
	}
	version, key := r.Header.Values("Sec-WebSocket-Version"), r.Header.Values("Sec-WebSocket-Key")
	if !upgrade || len(version) != 1 || version[0] != "13" || len(key) != 1 {
		return false
	}
	nonce, err := base64.StdEncoding.DecodeString(key[0])
	return err == nil && len(nonce) == 16
}

func proxyWebSocket(header http.Header) bool {
	upgrade := header.Values("Upgrade")
	return len(upgrade) == 1 && strings.EqualFold(upgrade[0], "websocket")
}

// proxyConnection은 Connection의 항목을 소문자로 돌려준다.
func proxyConnection(header http.Header) []string {
	options := strings.Split(strings.ToLower(strings.Join(header.Values("Connection"), ",")), ",")
	for i := range options {
		options[i] = strings.TrimSpace(options[i])
	}
	return options
}

func proxyUpgrading(r *http.Request) bool {
	return len(r.Header.Values("Upgrade")) > 0 || slices.Contains(proxyConnection(r.Header), "upgrade")
}

// proxyTargetRefusal은 업그레이드와 무관하게 거절할 요청을 가린다.
func proxyTargetRefusal(host string, r *http.Request) int {
	if r.Method == http.MethodConnect {
		return http.StatusMethodNotAllowed
	}
	if r.URL.Scheme != "" || r.URL.Host != "" || r.URL.Opaque != "" || !strings.HasPrefix(r.RequestURI, "/") {
		return http.StatusBadRequest
	}
	if r.Host != host {
		return http.StatusMisdirectedRequest
	}
	for _, option := range proxyConnection(r.Header) {
		switch option {
		case "", "close", "keep-alive", "upgrade": // 헤더가 없거나 비어 있으면 빈 항목이 나온다.
		default: // Connection에 적힌 헤더는 중계 때 지워지므로 Origin이나 인증정보를 숨길 수 있다.
			return http.StatusBadRequest
		}
	}
	for _, hop := range strings.Split(strings.Join(r.Header.Values("Via"), ","), ",") {
		if fields := strings.Fields(hop); len(fields) > 1 && strings.EqualFold(fields[1], host) {
			return http.StatusLoopDetected
		}
	}
	return 0
}

// proxyMeta는 신뢰 헤더를 정리한 요청에서 관측할 항목만 새 요청에 옮긴다.
func proxyMeta(r *http.Request) *http.Request {
	header := r.Header.Clone()
	for name := range header {
		if proxyCredential.MatchString(proxyName(name)) {
			delete(header, name)
		}
	}
	var query []string
	for _, pair := range strings.Split(r.URL.RawQuery, "&") {
		raw, _, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(raw)
		// 세미콜론을 구분자로 읽는 서버도 있어 이름을 확정할 수 없다.
		if pair == "" || err != nil || strings.Contains(pair, ";") || proxyCredential.MatchString(proxyName(name)) {
			continue
		}
		query = append(query, pair)
	}
	return &http.Request{
		Method:        r.Method,
		URL:           &url.URL{Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: strings.Join(query, "&")},
		Proto:         r.Proto,
		ProtoMajor:    r.ProtoMajor,
		ProtoMinor:    r.ProtoMinor,
		Header:        header,
		Body:          http.NoBody,
		ContentLength: r.ContentLength,
		Host:          r.Host,
		RemoteAddr:    r.RemoteAddr,
	}
}
