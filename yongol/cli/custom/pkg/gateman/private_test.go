package gateman

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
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
	config := strings.Replace(serveTestTongmun, "tongmun", "private", 1)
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
