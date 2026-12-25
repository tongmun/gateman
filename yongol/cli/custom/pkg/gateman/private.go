package gateman

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

const (
	serveModePrivate = "private"
	servePrivateHost = "bootstrap.tongmun.invalid" // 외부 DNS에 존재할 수 없는 설치 검증 전용 이름
	privateService   = "gateman-tongmun.gateman.svc"
)

// 비공개판에서만 직접 연결한 파드의 사설 주소를 쓴다. 일반 장부의 공개 주소 제한은 그대로 둔다.
func (s *ipStore) address(ip netip.Addr) (netip.Addr, error) {
	if s.site != privateService {
		return ipStoreAddress(ip)
	}
	if !ip.IsPrivate() || ip.Zone() != "" {
		return netip.Addr{}, errIPStoreAddress
	}
	return ip.Unmap(), nil
}

func (t *ipTrust) direct(r *http.Request) (netip.Addr, bool) {
	if r.TLS == nil || !r.TLS.HandshakeComplete || !t.proven(r.TLS) {
		return netip.Addr{}, false
	}
	for name := range r.Header {
		if proxyTrusted.MatchString(proxyName(name)) {
			return netip.Addr{}, false
		}
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || peer.Addr().Zone() != "" || !peer.Addr().IsPrivate() {
		return netip.Addr{}, false
	}
	return peer.Addr().Unmap(), true
}

// 검증 Job과 전용 릴레이는 서로 다른 디렉터리에서 공개 인증서만 읽는다.
func privateTrust(dir string) (*ipTrust, *x509.Certificate, error) {
	ca, err := os.ReadFile(filepath.Join(dir, "verify-ca.crt"))
	if err != nil {
		return nil, nil, errServeTLS
	}
	data, err := os.ReadFile(filepath.Join(dir, "verify.crt"))
	if err != nil {
		return nil, nil, errServeTLS
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, errServeTLS
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.IsCA {
		return nil, nil, errServeTLS
	}
	digest := sha256.Sum256(leaf.Raw)
	trust, err := pinnedClient(ca, hex.EncodeToString(digest[:]))
	if err != nil {
		return nil, nil, errServeTLS
	}
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: trust.roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, nil, errServeTLS
	}
	return trust, leaf, nil
}

// 초기 준비와 이후 프로브에 같은 검사를 쓴다. 원본에는 TLS 연결만 열고 업무 요청을 만들지 않는다.
func openPrivateGuard(ctx context.Context, dir string, server *x509.Certificate, roots *x509.CertPool, site string) (*ipGuard, error) {
	trust, client, err := privateTrust(dir)
	if err != nil {
		return nil, err
	}
	store, err := openIPStore(ctx, site)
	if err != nil {
		return nil, errIPGuardOpen
	}
	g := privateGuard(store, trust)
	g.syncReady = func() bool {
		now := time.Now()
		return !now.Before(server.NotBefore) && now.Before(server.NotAfter) && !now.Before(client.NotBefore) && now.Before(client.NotAfter)
	}
	g.checkStore = func(ctx context.Context) error {
		if err := store.privateReady(ctx); err != nil {
			return err
		}
		dial := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
		conn, err := dial.DialContext(ctx, "tcp", "tongmun-https.tongmun.svc:8444")
		if err != nil {
			return errServeTLS
		}
		conn.Close()
		return nil
	}
	return g, nil
}

func privateGuard(store *ipStore, trust *ipTrust) *ipGuard {
	viewer := trust.direct
	if store.site != privateService {
		viewer = trust.relayViewer
	}
	return &ipGuard{
		harden: trust.secure, viewer: viewer, isBlocked: store.blocked, violation: ipViolation, violate: store.violate,
		audit: store.privateAudit, closeStore: store.close,
		syncReady: func() bool { return true }, checkStore: store.privateReady,
		syncRun: func(ctx context.Context) { <-ctx.Done() }, syncWake: func() {},
		syncTotals: func() (uint64, uint64, uint64, uint64) { return 0, 0, 0, 0 },
	}
}

// 공인 접속자 주소는 지정한 mTLS 릴레이가 루프백에서 보낸 요청만 인정한다.
func (t *ipTrust) relayViewer(r *http.Request) (netip.Addr, bool) {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !peer.Addr().IsLoopback() {
		return netip.Addr{}, false
	}
	return t.viewer(r)
}

// 프로브는 삽입 권한과 테이블을 실제로 검사하되 가짜 감사 사건을 남기지 않는다.
const privateInsert = "INSERT INTO gate_audit (decision) VALUES ($1)"

func (s *ipStore) privateReady(ctx context.Context) error {
	if err := ipGuardLedger(s)(ctx); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return errIPStoreFailed
	}
	_, writeErr := tx.Exec(ctx, privateInsert, 0)
	if tx.Rollback(ctx) != nil || writeErr != nil {
		return errIPStoreFailed
	}
	return nil
}

// 0은 원본 전달 허용, 나머지는 입력 검사 단계의 거절 코드다. 원본 응답 기록이 아니다.
func (s *ipStore) privateAudit(ctx context.Context, decision int) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ipGuardTimeout)
	defer cancel()
	if _, err := s.pool.Exec(ctx, privateInsert, decision); err != nil {
		return errIPStoreFailed
	}
	return nil
}
