package gateman

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// 문서용 주소만 쓴다. 실패 메시지에는 주소 대신 v4·v6으로 적는다.
var (
	ipBastionV4 = netip.MustParseAddr("203.0.113.7")
	ipBastionV6 = netip.MustParseAddr("2001:db8::7")
)

// ipBastionPeer는 실제 동기화 단계와 실제 Bastion 목록을 메모리 연결로 잇는다.
type ipBastionPeer struct {
	path     string
	list     *bastionList
	snapshot ipSnapshot
	step     func(context.Context) ipSyncResult
	dials    int
	refuse   bool // 연결 실패
	mute     bool // Bastion은 처리했지만 응답을 잃음
	served   sync.WaitGroup
}

type ipBastionMuteConn struct{ net.Conn }

func (ipBastionMuteConn) Read([]byte) (int, error) { return 0, errors.New("synthetic") }

func newIPBastionPeer(t *testing.T) *ipBastionPeer {
	t.Helper()
	p := &ipBastionPeer{path: filepath.Join(t.TempDir(), "bastion.json")}
	p.restart(t)
	return p
}

// restart는 양쪽의 메모리 상태를 버리고 저장된 파일에서 다시 시작한다.
func (p *ipBastionPeer) restart(t *testing.T) {
	t.Helper()
	v4, v6 := netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")
	list, err := newBastionList(p.path, func(ip netip.Addr) bool { return v4.Contains(ip) || v6.Contains(ip) })
	if err != nil {
		t.Fatal("Bastion 목록을 열지 못함")
	}
	p.list = list
	s := newIPSync("", func(context.Context) (ipSnapshot, error) { return p.snapshot, nil }, nil)
	s.dial = func(context.Context) (net.Conn, error) {
		p.dials++
		if p.refuse {
			return nil, errors.New("synthetic")
		}
		client, server := net.Pipe()
		p.served.Go(func() { list.syncOne(server) })
		if p.mute {
			return ipBastionMuteConn{client}, nil
		}
		return client, nil
	}
	p.step = s.bastionStep()
}

func (p *ipBastionPeer) set(revision int64, entries ...ipEntry) {
	p.snapshot = ipSnapshot{Site: serveTongmunHost, Revision: revision, Entries: append([]ipEntry{}, entries...)}
}

// sync는 한 단계를 돌리고 Bastion이 처리를 끝낼 때까지 기다린다.
func (p *ipBastionPeer) sync(t *testing.T, stage string, want ipSyncResult) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), ipSyncBastionTimeout)
	defer cancel()
	got := p.step(ctx)
	p.served.Wait()
	if got != want {
		t.Fatalf("%s: 동기화 결과 %d, want %d", stage, got, want)
	}
}

func (p *ipBastionPeer) check(t *testing.T, stage string, now int64, v4, v6 bool) {
	t.Helper()
	got4, ready4 := p.list.blocked(ipBastionV4, now)
	got6, ready6 := p.list.blocked(ipBastionV6, now)
	if !ready4 || !ready6 {
		t.Fatalf("%s: 목록이 준비되지 않음", stage)
	}
	if got4 != v4 || got6 != v6 {
		t.Fatalf("%s: 차단 v4=%t v6=%t, want v4=%t v6=%t", stage, got4, got6, v4, v6)
	}
}

func TestIPBastionSync(t *testing.T) {
	now := time.Now().Unix()
	p := newIPBastionPeer(t)
	if blocked, ready := p.list.blocked(ipBastionV4, now); !blocked || ready {
		t.Fatal("첫 목록을 받기 전에 준비된 것으로 봄")
	}

	p.set(1)
	p.sync(t, "빈 목록", ipSyncDone)
	p.check(t, "빈 목록", now, false, false)
	p.sync(t, "같은 목록", ipSyncIdle)
	if p.dials != 1 {
		t.Fatalf("연결 %d회, want 1", p.dials)
	}

	// Bastion은 모르는 키를 거부하므로 성공은 WAF 표시가 전송되지 않았다는 뜻이기도 하다.
	p.set(2,
		ipEntry{IP: ipBastionV6.String(), Until: now + 1920, WAF: true},
		ipEntry{IP: ipBastionV4.String(), Until: now + 60})
	p.sync(t, "두 주소", ipSyncDone)
	p.check(t, "두 주소", now, true, true)
}

// 새 PG 장부의 첫 목록만으로 Bastion이 준비되어야 한다.
func TestIPBastionFirstLedger(t *testing.T) {
	store := ipStoreTestOpen(t, ipStoreTestSite(t), nil)
	first, err := store.ledger(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision != 1 || first.Entries == nil || len(first.Entries) != 0 {
		t.Fatalf("첫 목록의 세대 %d, 항목 %d개; 기대 1, 0개", first.Revision, len(first.Entries))
	}

	now := time.Now().Unix()
	p := newIPBastionPeer(t)
	if _, ready := p.list.blocked(ipBastionV4, now); ready {
		t.Fatal("첫 목록을 받기 전에 준비된 것으로 봄")
	}
	// Bastion은 통문 사이트만 받는다. 장부는 시험마다 새 사이트를 쓰고 보낼 때만 이름을 바꿔,
	// 같은 DB에서 다시 돌려도 첫 세대로 시작하게 한다.
	first.Site = serveTongmunHost
	p.snapshot = first
	p.sync(t, "새 장부", ipSyncDone)
	p.check(t, "새 장부", now, false, false)
}

// WAF 정책을 판정하지 못해 WAF용 조회가 실패해도 Bastion은 계속 맞춘다.
func TestIPBastionIgnoresWAFPolicyFailure(t *testing.T) {
	book := newIPSyncBook()
	s := newIPSyncBench(book, ipSyncPipe(ipSyncEcho), ipSyncAccept)
	s.read = func(context.Context) (ipSnapshot, error) { return ipSnapshot{}, errIPStoreFailed }
	ctx, cancel := context.WithTimeout(t.Context(), ipSyncBastionTimeout)
	defer cancel()
	if got := s.bastionStep()(ctx); got != ipSyncDone {
		t.Fatalf("Bastion 결과 %d, want %d", got, ipSyncDone)
	}
	if got := s.wafStep()(ctx); got != ipSyncFailed {
		t.Fatalf("WAF 결과 %d, want %d", got, ipSyncFailed)
	}
}

func TestIPBastionStaleRevision(t *testing.T) {
	now := time.Now().Unix()
	v4 := ipEntry{IP: ipBastionV4.String(), Until: now + 60}
	v6 := ipEntry{IP: ipBastionV6.String(), Until: now + 1920, WAF: true}
	p := newIPBastionPeer(t)
	p.set(3, v4)
	p.sync(t, "현재 개정", ipSyncDone)

	p.set(2, v6)
	p.sync(t, "옛 개정", ipSyncFailed)
	p.check(t, "옛 개정", now, true, false)

	p.restart(t)
	p.sync(t, "재시작 뒤 옛 개정", ipSyncFailed)
	p.check(t, "재시작 뒤 옛 개정", now, true, false)

	p.set(4, v6)
	p.sync(t, "새 개정", ipSyncDone)
	p.check(t, "새 개정", now, false, true)
}

func TestIPBastionRecoversAfterFailure(t *testing.T) {
	now := time.Now().Unix()
	v4 := ipEntry{IP: ipBastionV4.String(), Until: now + 60}
	v6 := ipEntry{IP: ipBastionV6.String(), Until: now + 1920, WAF: true}
	p := newIPBastionPeer(t)
	p.set(1)
	p.sync(t, "빈 목록", ipSyncDone)

	p.set(2, v4)
	p.refuse = true
	p.sync(t, "연결 실패", ipSyncFailed)
	p.check(t, "연결 실패", now, false, false)

	// 실패한 개정 2는 건너뛰고 그사이 바뀐 최신 목록만 간다.
	p.set(3, v6)
	p.refuse = false
	p.sync(t, "연결 복구", ipSyncDone)
	p.check(t, "연결 복구", now, false, true)

	p.set(4, v6, v4)
	p.mute = true
	p.sync(t, "응답 유실", ipSyncFailed)
	p.check(t, "응답 유실", now, true, true)

	p.mute = false
	p.sync(t, "응답 유실 뒤 재전송", ipSyncDone)
	p.check(t, "응답 유실 뒤 재전송", now, true, true)
}

func TestIPBastionRestartAndExpiry(t *testing.T) {
	now := time.Now().Unix()
	p := newIPBastionPeer(t)
	p.set(1,
		ipEntry{IP: ipBastionV6.String(), Until: now + 1920, WAF: true},
		ipEntry{IP: ipBastionV4.String(), Until: now + 60})
	p.sync(t, "두 주소", ipSyncDone)

	p.restart(t)
	p.check(t, "동기화 전 복구", now, true, true)
	p.sync(t, "재시작 뒤 같은 목록", ipSyncDone)

	// 새 목록을 받지 않아도 기한이 되면 각각 풀린다.
	p.check(t, "v4 만료 직전", now+59, true, true)
	p.check(t, "v4 만료", now+60, false, true)
	p.check(t, "v6 만료 직전", now+1919, false, true)
	p.check(t, "v6 만료", now+1920, false, false)

	p.set(2)
	p.sync(t, "해제 목록", ipSyncDone)
	p.check(t, "해제 목록", now, false, false)
	p.restart(t)
	p.check(t, "해제 뒤 재시작", now, false, false)
}

// 만료는 개정 번호를 올리지 않고 목록만 줄인다(bastionStep의 계약). Bastion도 이를 받아야 한다.
func TestIPBastionExpiryKeepsRevision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now().Unix()
		v4 := ipEntry{IP: ipBastionV4.String(), Until: now + 60}
		v6 := ipEntry{IP: ipBastionV6.String(), Until: now + 1920, WAF: true}
		p := newIPBastionPeer(t)
		p.set(1, v6, v4)
		p.sync(t, "만료 전", ipSyncDone)

		time.Sleep(time.Minute)
		p.set(1, v6)
		p.sync(t, "같은 개정의 만료", ipSyncDone)
		p.check(t, "같은 개정의 만료", time.Now().Unix(), false, true)
	})
}
