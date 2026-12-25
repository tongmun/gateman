package gateman

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrivateEntry(t *testing.T) {
	dir := t.TempDir()
	put := func(name, data string) {
		if os.WriteFile(filepath.Join(dir, name), []byte(data), 0600) != nil {
			t.Fatal("합성 파일 준비 실패")
		}
	}
	const host = "bootstrap.tongmun.invalid"
	config := strings.Replace(strings.Replace(serveTestTongmun, "tongmun", "private", 1), serveTongmunHost, host, 1)
	put("entry.json", config)
	put("tongmun.yaml", contractSpec)
	cert, key := serveTestPair(t, privateService, x509.ExtKeyUsageServerAuth, time.Hour)
	put("tls.crt", cert)
	put("tls.key", key)
	ca := newIPTrustTestCA(t)
	put("ca.crt", string(ca.pem))
	entry, err := loadServe(dir, dir)
	if err != nil || !entry.private || entry.relay != "" || entry.requireGuard(nil) == nil {
		t.Fatal("비공개 진입점 설정 실패")
	}
	for _, bad := range []string{
		serveTongmunHost, privateService, "other.tongmun.invalid", "a." + host, host + ".", host + ":8444", "Bootstrap.tongmun.invalid", "",
	} {
		if _, err := parseServeConfig([]byte(strings.Replace(config, host, bad, 1))); err != errServeConfig {
			t.Errorf("비공개 설정이 다른 Host %q 수락", bad)
		}
	}
	if _, err := parseServeConfig([]byte(strings.Replace(serveTestTongmun, serveTongmunHost, host, 1))); err != errServeConfig {
		t.Error("공개 통문 설정이 비공개 Host 수락")
	}
	// 등록하지 않은 경로의 404는 Host 검사를 지나 계약 집행에 닿았다는 뜻이다.
	for _, c := range []struct {
		host string
		want int
	}{
		{host, http.StatusNotFound},
		{serveTongmunHost, http.StatusMisdirectedRequest},
		{privateService, http.StatusMisdirectedRequest},
	} {
		r := httptest.NewRequest(http.MethodGet, "/missing", nil)
		r.Host = c.host
		w := httptest.NewRecorder()
		entry.handler.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("Host %q: 상태 %d, 기대 %d", c.host, w.Code, c.want)
		}
	}
	if _, _, err := privateTrust(dir); err == nil {
		t.Fatal("전용 CA 필수")
	}
	put("verify-ca.crt", string(ca.pem))
	client := ca.client(t)
	put("verify.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: client.Certificate[0]})))
	trust, _, err := privateTrust(dir)
	if err != nil {
		t.Fatal("검증 전용 지문 준비 실패")
	}
	server, _ := ipTrustTestServer(t, trust, &tls.Config{})
	if !ipTrustTestCall(t, server, client, nil, nil) || ipTrustTestCall(t, server, ca.client(t), nil, nil) {
		t.Fatal("클라이언트 인증서 고정 오류")
	}
	if _, err := parseServeConfig([]byte(strings.Replace(config, "policy\":\"tongmun", "policy\":\"website", 1))); err == nil {
		t.Fatal("통문 정책 강제 필요")
	}
}

func TestPrivateGuard(t *testing.T) {
	ipStoreTestSite(t)
	ctx := t.Context()
	store := ipStoreTestOpen(t, privateService, nil)
	trust, _, state := ipTrustTestEvidence(t)
	g := privateGuard(store, trust)
	if !g.ready(ctx) {
		t.Fatal("격리 장부 또는 감사 준비 실패")
	}
	obs := newEntryObserver(mustContract(t))
	obs.guard = g
	inspect := serveInspect(obs, true)
	var raw [16]byte
	rand.Read(raw[:])
	raw[0] = 0xfd
	addr := netip.AddrFrom16(raw)
	call := func(path string, header bool, want int) {
		req := ipTrustTestRequest(state)
		req.URL.Path = path
		req.RequestURI = path
		req.RemoteAddr = netip.AddrPortFrom(addr, 443).String()
		if header {
			req.Header.Set(ipTrustTestHeader, ipTrustTestV4)
		}
		release, status := inspect(req)
		release()
		if status != want {
			t.Fatalf("판정 %d, 기대 %d", status, want)
		}
	}
	call("/documents/summary", false, 0)
	call("/missing", false, http.StatusNotFound)
	call("/documents/summary", true, http.StatusForbidden)
	if _, err := ipStoreAddress(addr); err == nil {
		t.Fatal("공개 장부 사설 주소 허용")
	}
	if _, err := store.address(ipStoreTestAddr(1)); err == nil {
		t.Fatal("내부 장부 공개 주소 허용")
	}
	g.audit = func(ctx context.Context, n int) error { return errIPStoreFailed }
	call("/documents/summary", false, http.StatusServiceUnavailable)
	g.audit = store.privateAudit
	ipStoreTestViolate(t, store, addr, true)
	call("/documents/summary", false, http.StatusTooManyRequests)
	store.close()
	if g.ready(ctx) {
		t.Fatal("장부 중단 후 준비 오류")
	}
	call("/documents/summary", false, http.StatusServiceUnavailable)
}

func TestRemoteGate(t *testing.T) {
	const entry = `{"mode":"remote","host":"portal.example.org","upstream":"https://tongmun-https.tongmun.svc:8444","policy":"tongmun"}`
	for _, bad := range []string{
		strings.Replace(entry, "portal.example.org", "pod.tongmun.svc", 1),
		strings.Replace(entry, "portal.example.org", "portal.invalid", 1),
		strings.Replace(entry, "portal.example.org", "localhost", 1),
		strings.Replace(entry, "8444", "8443", 1),
		strings.Replace(entry, "policy\":\"tongmun", "policy\":\"website", 1),
	} {
		if _, err := parseServeConfig([]byte(bad)); err == nil {
			t.Fatal("잘못된 릴레이 진입점 수락")
		}
	}
	dir := t.TempDir()
	cert, key := serveTestPair(t, privateService, x509.ExtKeyUsageServerAuth, time.Hour)
	trust, ca, state := ipTrustTestEvidence(t)
	for name, data := range map[string]string{
		"entry.json": entry, "tongmun.yaml": contractSpec,
		"tls.crt": cert, "tls.key": key, "ca.crt": string(ca.pem),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal("합성 설정 작성 실패")
		}
	}
	e, err := loadServe(dir, dir)
	if err != nil || !e.remote || e.private || e.relay != "" || e.requireGuard(nil) == nil {
		t.Fatal("릴레이 전용 진입점 검증 실패")
	}
	request := ipTrustTestRequest(state, ipTrustTestV4)
	request.RemoteAddr = "127.0.0.1:12345"
	if _, ok := trust.relayViewer(request); !ok {
		t.Fatal("전용 릴레이 연결 거절")
	}
	request.Header.Set("Tongctl-Setup", strings.Repeat("a", 64))
	if proxyMeta(request).Header.Get("Tongctl-Setup") != "" {
		t.Fatal("인증 증거가 관측에 포함됨")
	}
	for _, modify := range []func(*http.Request){
		func(r *http.Request) { r.RemoteAddr = "10.0.0.1:8444" },
		func(r *http.Request) { r.TLS = nil },
		func(r *http.Request) { r.Header.Del(ipTrustTestHeader) },
		func(r *http.Request) { r.Header.Add(ipTrustTestHeader, ipTrustTestV4) },
		func(r *http.Request) { r.Header.Set(ipTrustTestHeader, "192.168.1.1") },
	} {
		r := request.Clone(t.Context())
		modify(r)
		if _, ok := trust.relayViewer(r); ok {
			t.Fatal("검증하지 못한 릴레이 요청 수락")
		}
	}
}
