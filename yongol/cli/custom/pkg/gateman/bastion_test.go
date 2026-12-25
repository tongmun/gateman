package gateman

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 문서용 주소는 이 시험의 합성 허용 함수에서만 받는다.
const bastionTestIP = "192.0.2.17"

func bastionSynthetic(a netip.Addr) bool {
	return a.String() == bastionTestIP || a.String() == "2001:db8::1"
}
func bastionSnapshot(rev, until int64) string {
	return fmt.Sprintf("{\"site\":%q,\"revision\":%d,\"entries\":[{\"ip\":%q,\"until\":%d}]}\n", serveTongmunHost, rev, bastionTestIP, until)
}
func bastionSend(t *testing.T, l *bastionList, s string) string {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	go l.syncOne(a)
	_ = b.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(b, s)
	out, _ := io.ReadAll(b)
	return string(out)
}
func TestBastionList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot")
	l, err := newBastionList(path, bastionSynthetic)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr(bastionTestIP)
	if _, ready := l.blocked(ip, 0); ready {
		t.Fatal("unexpected initial state")
	}
	now := time.Now().Unix()
	for i, m := range []int64{1, 2, 4, 8, 16, 32, 64, 1440} {
		until := now + 60*m
		line := bastionSnapshot(int64(i+1), until)
		ack := fmt.Sprintf("{\"revision\":%d}\n", i+1)
		if bastionSend(t, l, line) != ack || bastionSend(t, l, line) != ack {
			t.Fatal("snapshot not acknowledged", m)
		}
		if block, ready := l.blocked(ip, until-1); !block || !ready {
			t.Fatal("early release")
		}
		if block, ready := l.blocked(ip, until); block || !ready {
			t.Fatal("late release")
		}
		if bastionSend(t, l, bastionSnapshot(int64(i+1), until+1)) != "" {
			t.Fatal("conflict accepted")
		}
	}
	l, err = newBastionList(path, bastionSynthetic)
	if err != nil {
		t.Fatal(err)
	}
	if block, ready := l.blocked(ip, now); !block || !ready {
		t.Fatal("restart lost snapshot")
	}
	line := bastionSnapshot(9, now+60)
	for i, bad := range []string{
		bastionSnapshot(7, now+90), bastionSnapshot(9, now+90000),
		strings.Replace(line, serveTongmunHost, "other.invalid", 1),
		strings.Replace(line, bastionTestIP, "127.0.0.1", 1),
		strings.Replace(line, "\"revision\":9", "\"revision\":9,\"revision\":9", 1),
		strings.Replace(line, "\"until\"", "\"unknown\"", 1),
		strings.Replace(line, "\"ip\"", "\"ip\":\"192.0.2.17\",\"ip\"", 1),
		line + line, strings.Repeat(" ", 1<<20) + line,
	} {
		if bastionSend(t, l, bad) != "" {
			t.Fatal("invalid snapshot accepted", i)
		}
	}
	if block, ready := l.blocked(ip, now); !block || !ready {
		t.Fatal("bad update lost snapshot")
	}
	if bastionSend(t, l, "{\"revision\":10,\"site\":\"tm.parkjunwoo.com\",\"entries\":[]}\n") == "" {
		t.Fatal("release failed")
	}
	if block, ready := l.blocked(ip, now); block || !ready {
		t.Fatal("release ignored")
	}
	if bastionSend(t, l, line) != "" {
		t.Fatal("old revision restored")
	}
	if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newBastionList(path, bastionSynthetic); err == nil {
		t.Fatal("corrupt state accepted")
	}
}

func TestBastionShared(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.cidr")
	if _, err := bastionViewers(path); err == nil {
		t.Fatal("missing exclusions allowed")
	}
	if err := os.WriteFile(path, []byte("64.0.0.0/8\n2600::/16\n"), 0600); err != nil {
		t.Fatal(err)
	}
	allow, err := bastionViewers(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, ip := range []string{"64.1.2.3", "2600::1", "10.0.0.1", "127.0.0.1", "::1", "fe80::1", "::ffff:64.1.2.3", "100.64.0.1", "224.0.0.1", bastionTestIP, "2001:db8::1", "fc00::1"} {
		if allow(netip.MustParseAddr(ip)) {
			t.Fatal("unsafe viewer", i)
		}
	}
	if !allow(netip.MustParseAddr("65.1.2.3")) || !allow(netip.MustParseAddr("2700::1")) {
		t.Fatal("overbroad exclusion")
	}
}
func bastionTestReq() *http.Request {
	r := httptest.NewRequest("GET", "/front/", nil)
	r.Host = serveTongmunHost
	r.Header.Set("X-TM-Origin", "synthetic")
	r.Header.Set("CloudFront-Viewer-Country", "KR")
	r.Header.Set("CloudFront-Viewer-Address", bastionTestIP+":443")
	return r
}
func TestBastionEdge(t *testing.T) {
	l, err := newBastionList(filepath.Join(t.TempDir(), "state"), bastionSynthetic)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	edge := &bastionEdge{token: "synthetic", allowed: bastionSynthetic, list: l, next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("X-GateMan-Viewer-IP") != "2001:db8::1" || len(r.Header.Values("X-GateMan-Viewer-IP")) != 1 {
			t.Error("viewer not replaced")
		}
		for _, name := range []string{"X-Forwarded-For", "X-TM-Origin", "X-Tongmun-Email", "X_Real_IP", "CloudFront-Viewer-Address", "CloudFront-Viewer-Country"} {
			if r.Header.Get(name) != "" {
				t.Error("trusted header forwarded", name)
			}
		}
		w.WriteHeader(204)
	})}
	check := func(r *http.Request, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		edge.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("status %d want %d", w.Code, want)
		}
	}
	check(bastionTestReq(), 503)
	bastionSend(t, l, bastionSnapshot(1, time.Now().Unix()+60))
	check(bastionTestReq(), 403)
	for _, key := range []string{"CloudFront-Viewer-Country", "CloudFront-Viewer-Address", "X-TM-Origin"} {
		r := bastionTestReq()
		r.Header.Set("CloudFront-Viewer-Address", "[2001:db8::1]:443")
		v := r.Header.Get(key)
		r.Header.Del(key)
		check(r, 403)
		r.Header.Set(key, "unknown")
		check(r, 403)
		r.Header.Set(key, v)
		r.Header.Add(key, v)
		check(r, 403)
	}
	r := bastionTestReq()
	r.Header.Set("CloudFront-Viewer-Address", "[2001:db8::1]:443")
	for _, name := range []string{"X-Forwarded-For", "X-Tongmun-Email", "X_Real_IP", "X-GateMan-Viewer-IP"} {
		r.Header.Set(name, "untrusted")
	}
	check(r, 204)
	stale := time.Now().Add(-3 * ipSyncRefresh)
	l.lastSync.Store(&stale)
	live := bastionTestReq()
	live.Header.Set("CloudFront-Viewer-Address", "[2001:db8::1]:443")
	check(live, 503)
	check(bastionTestReq(), 403)
	if calls != 1 {
		t.Fatal("rejection reached backend")
	}
}

func TestBastionSocket(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sync"), 0700); err != nil {
		t.Fatal(err)
	}
	l, err := bastionSocket(dir, "sync")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("unix", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	peer, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	uid := uint32(os.Geteuid())
	if !bastionSender(peer, uid) || bastionSender(peer, uid+1) {
		t.Fatal("socket peer uid not enforced")
	}
}

func TestBastionRejectPlainTLS(t *testing.T) {
	serverPEM, key := serveTestPair(t, serveTongmunHost, x509.ExtKeyUsageServerAuth, time.Hour)
	leaf, err := tls.X509KeyPair([]byte(serverPEM), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(serverPEM))
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("request reached server without client certificate request")
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	s.StartTLS()
	defer s.Close()
	w := httptest.NewRecorder()
	bastionProxy(s.Listener.Addr().String(), &tls.Config{ServerName: serveTongmunHost, RootCAs: pool, Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS13}).ServeHTTP(w, bastionTestReq())
	if w.Code != 502 {
		t.Fatal("non-mTLS accepted")
	}
}

func TestBastionReencrypt(t *testing.T) {
	serverPEM, serverKey := serveTestPair(t, serveTongmunHost, x509.ExtKeyUsageServerAuth, time.Hour)
	clientPEM, clientKey := serveTestPair(t, "bastion.invalid", x509.ExtKeyUsageClientAuth, time.Hour)
	pair := func(crt, key string) tls.Certificate {
		p, e := tls.X509KeyPair([]byte(crt), []byte(key))
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	roots := func(crt string) *x509.CertPool {
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM([]byte(crt))
		return pool
	}
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Host != serveTongmunHost || r.Header.Get("Authorization") != "Bearer synthetic" || r.Header.Get("Cookie") != "session=synthetic" || r.Header.Get("X-GateMan-Viewer-IP") != bastionTestIP {
			t.Error("wrong tunnel authentication")
		}
		w.WriteHeader(204)
	}))
	upstream.Config.ErrorLog = log.New(io.Discard, "", 0)
	upstream.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair(serverPEM, serverKey)}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots(clientPEM)}
	upstream.StartTLS()
	defer upstream.Close()
	config := &tls.Config{RootCAs: roots(serverPEM), Certificates: []tls.Certificate{pair(clientPEM, clientKey)}, ServerName: serveTongmunHost, MinVersion: tls.VersionTLS13}
	for i, want := range []int{204, 502, 502} {
		cfg := config.Clone()
		if i == 1 {
			cfg.Certificates = nil
		}
		if i == 2 {
			cfg.ServerName = "other.invalid"
		}
		w := httptest.NewRecorder()
		r := bastionTestReq().WithContext(context.Background())
		r.Header.Set("Authorization", "Bearer synthetic")
		r.Header.Set("Cookie", "session=synthetic")
		r.Header.Set("X-GateMan-Viewer-IP", bastionTestIP)
		bastionProxy(upstream.Listener.Addr().String(), cfg).ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("mTLS test %d status %d", i, w.Code)
		}
	}
}
