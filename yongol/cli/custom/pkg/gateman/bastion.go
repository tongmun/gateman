package gateman

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// 외부 TLS는 Apache에서 끝난다. 관리용 소켓과 웹 소켓은 서로 다른 그룹만 연결할 수 있다.
const bastionTarget = "127.0.0.1:18444"

func serveBastion(ctx context.Context, configDir, tlsDir string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(configDir, "entry.json"))
	if err != nil {
		return false, nil
	}
	val, issue := decodeBody(data)
	c, ok := val.(map[string]any)
	if !ok || c["mode"] != "bastion" {
		return false, nil
	}
	if issue != contractOK || len(c) != 4 || c["host"] != serveTongmunHost || c["upstream"] != "https://"+bastionTarget || c["policy"] != "tongmun" {
		return true, errServeConfig
	}
	return true, runBastion(ctx, configDir, tlsDir, "/run/gateman", "/var/lib/gateman/bastion.json")
}

func runBastion(ctx context.Context, configDir, tlsDir, runDir, state string) error {
	allowed, err := bastionViewers(filepath.Join(configDir, "shared.cidr"))
	if err != nil {
		return err
	}
	list, err := newBastionList(state, allowed)
	if err != nil {
		return errServeConfig
	}
	secret, err := os.ReadFile(filepath.Join(tlsDir, "origin.token"))
	token := strings.TrimSuffix(string(secret), "\n")
	decoded, bad := hex.DecodeString(token)
	if err != nil || bad != nil || len(decoded) != 32 {
		return errServeTLS
	}
	info, err := os.Lstat(filepath.Join(tlsDir, "origin.token"))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0037 != 0 {
		return errServeTLS
	}
	account, err := user.Lookup("tm-sync")
	if err != nil {
		return errServeConfig
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil || uid == 0 || uid == uint64(os.Geteuid()) {
		return errServeConfig
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(tlsDir, "tls.crt"), filepath.Join(tlsDir, "tls.key"))
	if err != nil {
		return errServeTLS
	}
	roots := x509.NewCertPool()
	ca, err := os.ReadFile(filepath.Join(tlsDir, "ca.crt"))
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return errServeTLS
	}
	proxy := bastionProxy(bastionTarget, &tls.Config{ServerName: serveTongmunHost, RootCAs: roots, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	web, err := bastionSocket(runDir, "web")
	if err != nil {
		return errServeListen
	}
	defer web.Close()
	syncer, err := bastionSocket(runDir, "sync")
	if err != nil {
		return errServeListen
	}
	defer syncer.Close()
	edge := &bastionEdge{list: list, allowed: allowed, token: token, next: proxy}
	server := &http.Server{Handler: edge, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	defer server.Close()
	done := make(chan struct{}, 2)
	go func() { defer func() { done <- struct{}{} }(); _ = server.Serve(web) }()
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			conn, e := syncer.Accept()
			if e != nil {
				return
			}
			if !bastionSender(conn, uint32(uid)) {
				conn.Close()
				continue
			}
			list.syncOne(conn)
		}
	}()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	defer edge.report()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-done:
			return errServeStopped
		case <-tick.C:
			edge.report()
		}
	}
}

// SSH의 전용 로컬 전달 계정이 연결한 Unix 소켓만 받는다.
func bastionSender(conn net.Conn, uid uint32) bool {
	u, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return false
	}
	var matched bool
	err = raw.Control(func(fd uintptr) {
		cred, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		matched = e == nil && cred.Uid == uid
	})
	return err == nil && matched
}

func bastionSocket(dir, kind string) (net.Listener, error) {
	path := filepath.Join(dir, kind, "bastion.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0660); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// 실제 뷰어가 될 수 없는 주소와 운영자가 따로 지정한 공유 중계 주소를 모두 제외한다.
func bastionViewers(path string) (func(netip.Addr) bool, error) {
	data, err := os.ReadFile(path)
	shared := strings.Fields(string(data))
	if err != nil || len(shared) == 0 {
		return nil, errServeConfig
	}
	var trust ipTrust
	for _, raw := range shared {
		prefix, e := netip.ParsePrefix(raw)
		if e != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() || prefix.Bits() == 0 {
			return nil, errServeConfig
		}
		trust.exclusions = append(trust.exclusions, prefix)
	}
	return func(ip netip.Addr) bool {
		return ip.Zone() == "" && !ip.Is4In6() && trust.public(ip)
	}, nil
}

type bastionEdge struct {
	token                                 string
	allowed                               func(netip.Addr) bool
	list                                  *bastionList
	next                                  http.Handler
	rejected, blocked, unready, forwarded atomic.Uint64
}

func (b *bastionEdge) report() {
	fmt.Fprintf(os.Stderr, "bastion rejected=%d blocked=%d unready=%d forwarded=%d\n", b.rejected.Load(), b.blocked.Load(), b.unready.Load(), b.forwarded.Load())
}

func bastionSingle(h http.Header, key string) string {
	v := h.Values(key)
	if len(v) != 1 {
		return ""
	}
	return v[0]
}

func (b *bastionEdge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	viewer, err := netip.ParseAddrPort(bastionSingle(r.Header, "CloudFront-Viewer-Address"))
	if err != nil || viewer.Port() == 0 || !b.allowed(viewer.Addr()) || bastionSingle(r.Header, "CloudFront-Viewer-Country") != "KR" ||
		subtle.ConstantTimeCompare([]byte(bastionSingle(r.Header, "X-TM-Origin")), []byte(b.token)) != 1 {
		b.rejected.Add(1)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	now := time.Now()
	blocked, ready := b.list.blocked(viewer.Addr(), now.Unix())
	if !ready || (!blocked && !b.list.fresh(now)) {
		b.unready.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if blocked {
		b.blocked.Add(1)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if status := tongmunRefusal(serveTongmunHost, r); status != 0 {
		b.rejected.Add(1)
		w.WriteHeader(status)
		return
	}
	if r.ContentLength > 1<<20 {
		b.rejected.Add(1)
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	}
	for name := range r.Header {
		n := proxyName(name)
		if proxyTrusted.MatchString(n) || strings.HasPrefix(n, "x-gateman-") || strings.HasPrefix(n, "cloudfront-") || n == "x-tm-origin" {
			delete(r.Header, name)
		}
	}
	r.Header.Set("X-GateMan-Viewer-IP", viewer.Addr().String())
	r.Trailer = nil
	b.forwarded.Add(1)
	b.next.ServeHTTP(w, r)
}

// IP 방어를 끈 GateMan은 클라이언트 인증서를 요청하지 않는다. HTTP 전송 전에 중단한다.
func bastionDial(config *tls.Config) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if len(config.Certificates) != 1 {
			return nil, errServeTLS
		}
		conf := config.Clone()
		requested := false
		conf.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if err := info.SupportsCertificate(&config.Certificates[0]); err != nil {
				return nil, errServeTLS
			}
			requested = true
			return &config.Certificates[0], nil
		}
		dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: proxyDialTimeout}, Config: conf}
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, errServeTLS
		}
		if !requested {
			conn.Close()
			return nil, errServeTLS
		}
		return conn, nil
	}
}

func bastionProxy(target string, config *tls.Config) http.Handler {
	return &httputil.ReverseProxy{
		Transport: &http.Transport{DialTLSContext: bastionDial(config), DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: 60 * time.Second},
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme = "https"
			p.Out.URL.Host = target
			p.Out.URL.RawQuery = p.In.URL.RawQuery
			p.Out.Host = serveTongmunHost
			p.Out.Trailer = nil
		},
		ErrorLog: log.New(io.Discard, "", 0),
		ModifyResponse: func(r *http.Response) error {
			r.Header.Set("Cache-Control", "no-store")
			if r.StatusCode == http.StatusSwitchingProtocols && !(proxyWebSocket(r.Request.Header) && proxyWebSocket(r.Header)) {
				return errProxyResponse
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) },
	}
}
