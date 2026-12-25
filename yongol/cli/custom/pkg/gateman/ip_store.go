package gateman

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	ipStoreFirst = int64(60)           // 첫 차단 기간(초)
	ipStoreMost  = int64(24 * 60 * 60) // 한 번의 차단 기간 상한(초)
	ipStoreReset = int64(24 * 60 * 60) // 만료 뒤 이만큼 재위반이 없으면 처음부터 센다(초).

	ipStoreActive = 10000 // 사이트마다 동시에 차단할 수 있는 IP 수

	ipStoreConns   = 4
	ipStoreConnect = 3 * time.Second
	ipStoreWait    = 3 * time.Second // 연결과 잠금 대기를 포함한 작업 한 번의 기한

	ipStoreBoot       = 12 * time.Second // 부팅할 때 첫 연결의 재시도를 모두 합친 기한
	ipStoreRetryFirst = 250 * time.Millisecond
	ipStoreRetryMost  = 2 * time.Second

	ipStoreClock = `floor(extract(epoch FROM clock_timestamp()))::bigint`
)

// 오류에는 IP, 접속 정보, DB의 원래 오류를 담지 않는다.
var (
	errIPStoreOpen    = errors.New("gateman: IP 장부 설정, 연결 또는 schema 준비 오류")
	errIPStoreFailed  = errors.New("gateman: IP 장부 작업 실패")
	errIPStoreAddress = errors.New("gateman: 공개 IP가 아님")
	errIPStoreFull    = errors.New("gateman: IP 장부의 차단 용량이 참")
)

// ipSnapshot은 한 세대의 차단 목록이다. 같은 Revision이면 내용도 같다.
type ipSnapshot struct {
	Site     string    `json:"site"`
	Revision int64     `json:"revision"`
	Entries  []ipEntry `json:"entries"` // IP 오름차순. 비어 있어도 nil이 아니다.
}

// ipEntry의 Until은 UTC Unix 초이며 이 시각부터 차단하지 않는다.
type ipEntry struct {
	IP    string `json:"ip"`
	Until int64  `json:"until"`
	WAF   bool   `json:"-"`
}

// ipStore는 사이트 하나의 차단 장부다. 여러 파드의 변경은 DB의 사이트 행 잠금으로 순서를 정한다.
type ipStore struct {
	pool  *pgxpool.Pool
	site  string
	limit int64
	now   func(db int64) int64 // DB 시각을 받아 판정에 쓸 시각을 돌려준다. 시험에서만 바꾼다.
}

// openIPStore는 PG 환경 변수로 연결한다. k8s/gateman-ip.sql로 준비한 schema가 없으면 실패한다.
func openIPStore(ctx context.Context, site string) (*ipStore, error) {
	config, err := ipStoreConfig()
	if err != nil {
		return nil, err
	}
	return newIPStore(ctx, site, config)
}

func ipStoreConfig() (*pgxpool.Config, error) {
	// 비어 있으면 드라이버가 로컬 기본값으로 연결하므로 먼저 거절한다.
	for _, name := range []string{"PGHOST", "PGUSER", "PGDATABASE"} {
		if os.Getenv(name) == "" {
			return nil, errIPStoreOpen
		}
	}
	config, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, errIPStoreOpen
	}
	// 여러 호스트나 sslmode가 만든 대체 연결도 모두 검사해 평문이나 약한 검증으로 내려가지 않게 한다.
	if !ipStoreSecure(config.ConnConfig.Host, config.ConnConfig.TLSConfig) {
		return nil, errIPStoreOpen
	}
	for _, other := range config.ConnConfig.Fallbacks {
		if !ipStoreSecure(other.Host, other.TLSConfig) {
			return nil, errIPStoreOpen
		}
	}
	config.MaxConns = ipStoreConns
	config.MinConns = 0
	config.ConnConfig.ConnectTimeout = ipStoreConnect
	params := config.ConnConfig.RuntimeParams
	// 계정과 이름이 같은 전용 schema만 본다. public의 같은 이름 테이블은 쓰지 않는다.
	params["search_path"] = pgx.Identifier{config.ConnConfig.User}.Sanitize() + ", pg_temp"
	params["statement_timeout"] = "3000"
	params["lock_timeout"] = "3000"
	params["idle_in_transaction_session_timeout"] = "5000"
	return config, nil
}

// ipStoreSecure는 인증서와 서버 이름을 모두 검증하는 TLS(verify-full)만 받는다. /tmp/ 아래의 격리 Unix socket은 예외다.
func ipStoreSecure(host string, config *tls.Config) bool {
	if strings.HasPrefix(host, "/tmp/") && filepath.Clean(host) == host {
		return true
	}
	return config != nil && !config.InsecureSkipVerify && config.ServerName == host
}

func newIPStore(ctx context.Context, site string, config *pgxpool.Config) (*ipStore, error) {
	if site == "" || len(site) > 253 {
		return nil, errIPStoreOpen
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, errIPStoreOpen
	}
	if err := ipStorePing(ctx, pool.Ping); err != nil {
		pool.Close()
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, ipStoreWait)
	defer cancel()
	if _, err = pool.Exec(ctx, `SELECT ip, until, duration, revision, active FROM ip_blocks WHERE site = $1 LIMIT 0`, site); err == nil {
		_, err = pool.Exec(ctx, `INSERT INTO ip_sites (site) VALUES ($1) ON CONFLICT (site) DO NOTHING`, site)
	}
	if err != nil {
		pool.Close()
		return nil, errIPStoreOpen
	}
	return &ipStore{pool: pool, site: site, limit: ipStoreActive, now: func(db int64) int64 { return db }}, nil
}

// ipStorePing은 부팅할 때의 첫 연결만 확인한다. 네트워크 일시 실패와 DB 기동 대기만 ipStoreBoot 안에서 다시 시도한다.
func ipStorePing(ctx context.Context, ping func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, ipStoreBoot)
	defer cancel()
	for delay := ipStoreRetryFirst; ; delay = min(delay*2, ipStoreRetryMost) {
		err := ping(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil || !ipStoreTransient(err) {
			return errIPStoreOpen
		}
		select {
		case <-ctx.Done():
			return errIPStoreOpen
		case <-time.After(delay):
		}
	}
}

// ipStoreTransient는 기다리면 풀릴 수 있는 네트워크 오류와 DB 기동 대기만 참이다. 모르는 오류는 거짓이다.
// 여러 주소의 오류가 묶여 있으면 모두 일시 실패여야 한다. 하나라도 TLS나 인증 오류면 다시 시도하지 않는다.
func ipStoreTransient(err error) bool {
	switch e := err.(type) {
	case nil:
		return false
	case *pgconn.PgError:
		return e.Code == "57P03" // PostgreSQL이 기동 중이라 아직 연결을 받을 수 없다.
	case *net.DNSError: // 없는 이름은 설정 오류로 본다.
		return !e.IsNotFound && (e.IsTimeout || e.IsTemporary)
	case interface{ Unwrap() []error }:
		all := e.Unwrap()
		return len(all) > 0 && !slices.ContainsFunc(all, func(err error) bool { return !ipStoreTransient(err) })
	case interface{ Unwrap() error }:
		return ipStoreTransient(e.Unwrap())
	case syscall.Errno:
		switch e {
		case syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.ECONNABORTED, syscall.ETIMEDOUT,
			syscall.ENETDOWN, syscall.ENETUNREACH, syscall.EHOSTDOWN, syscall.EHOSTUNREACH:
			return true
		}
		return false
	case interface{ Timeout() bool }: // 연결 기한 초과
		return e.Timeout()
	}
	return false
}

func (s *ipStore) close() { s.pool.Close() }

// blocked는 잠금 없이 현재 차단 여부만 읽는다.
func (s *ipStore) blocked(ctx context.Context, ip netip.Addr) (bool, error) {
	ip, err := s.address(ip)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, ipStoreWait)
	defer cancel()
	var active bool
	var until, now int64
	err = s.pool.QueryRow(ctx, `SELECT active, until, `+ipStoreClock+` FROM ip_blocks WHERE site = $1 AND ip = $2`, s.site, ip).
		Scan(&active, &until, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, errIPStoreFailed
	}
	return active && s.now(now) < until, nil
}

// violate는 확정된 위반을 기록한다. 새로 차단하면 참, 이미 차단 중이면 아무것도 바꾸지 않고 거짓이다.
// 오류가 나도 기록이 끝났을 수 있다. 다시 호출해도 차단 중에는 단계가 오르지 않는다.
func (s *ipStore) violate(ctx context.Context, ip netip.Addr) (bool, error) {
	ip, err := s.address(ip)
	if err != nil {
		return false, err
	}
	var added bool
	_, err = s.change(ctx, func(ctx context.Context, tx pgx.Tx, revision, now int64) (bool, error) {
		var active bool
		var until, duration int64 // 기록이 없으면 0으로 남는다.
		err := tx.QueryRow(ctx, `SELECT active, until, duration FROM ip_blocks WHERE site = $1 AND ip = $2`, s.site, ip).
			Scan(&active, &until, &duration)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return false, err
		}
		if active {
			return false, nil
		}
		var count int64
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM ip_blocks WHERE site = $1 AND active`, s.site).Scan(&count); err != nil {
			return false, err
		}
		if count >= s.limit {
			return false, errIPStoreFull
		}
		duration = ipStoreDuration(duration, until, now)
		_, err = tx.Exec(ctx, `INSERT INTO ip_blocks (site, ip, until, duration, revision, active)
			VALUES ($1, $2, $3, $4, $5, true)
			ON CONFLICT (site, ip) DO UPDATE SET until = EXCLUDED.until, duration = EXCLUDED.duration,
				revision = EXCLUDED.revision, active = true`,
			s.site, ip, now+duration, duration, revision+1)
		added = err == nil
		return added, err
	})
	return added && err == nil, err
}

// ledger는 Bastion에 보낼 현재 목록을 돌려준다. WAF 정책을 판정하지 않으므로 정책 오류와 무관하며 WAF는 늘 거짓이다.
func (s *ipStore) ledger(ctx context.Context) (ipSnapshot, error) {
	result, _, err := s.active(ctx)
	return result, err
}

// active는 만료를 먼저 반영한 현재 목록과, 같은 순서의 차단 기간을 돌려준다.
func (s *ipStore) active(ctx context.Context) (ipSnapshot, []int64, error) {
	result := ipSnapshot{Site: s.site, Entries: []ipEntry{}}
	var durations []int64
	revision, err := s.change(ctx, func(ctx context.Context, tx pgx.Tx, _, _ int64) (bool, error) {
		rows, err := tx.Query(ctx, `SELECT ip, until, duration FROM ip_blocks WHERE site = $1 AND active ORDER BY ip`, s.site)
		if err != nil {
			return false, err
		}
		var ip netip.Addr
		var until, duration int64
		_, err = pgx.ForEachRow(rows, []any{&ip, &until, &duration}, func() error {
			result.Entries = append(result.Entries, ipEntry{IP: ip.String(), Until: until})
			durations = append(durations, duration)
			return nil
		})
		return false, err
	})
	if err != nil {
		return ipSnapshot{}, nil, err
	}
	result.Revision = revision
	return result, durations, nil
}

// snapshot은 현재 목록에 WAF 대상 여부를 더해 돌려준다. 정책을 판정하지 못하면 실패한다.
func (s *ipStore) snapshot(ctx context.Context) (ipSnapshot, error) {
	result, durations, err := s.active(ctx)
	if err != nil {
		return ipSnapshot{}, err
	}

	// 기간은 몇 단계뿐이므로 단계마다 한 번만, 잠금을 푼 뒤에 판정한다.
	eligible := make(map[int64]bool)
	for i, duration := range durations {
		waf, known := eligible[duration]
		if !known {
			if waf, err = ipWAFEligible(duration); err != nil {
				return ipSnapshot{}, errIPStoreFailed
			}
			eligible[duration] = waf
		}
		result.Entries[i].WAF = waf
	}
	return result, nil
}

// release는 승인할 때 본 목록의 revision으로 그 차단을 푼다. 그 뒤에 새로 만든 차단이면 거짓이다.
// 위반 단계는 남으며, 지금을 만료 시각으로 삼아 초기화 대기를 센다.
func (s *ipStore) release(ctx context.Context, ip netip.Addr, revision int64) (bool, error) {
	ip, err := s.address(ip)
	if err != nil {
		return false, err
	}
	var released bool
	_, err = s.change(ctx, func(ctx context.Context, tx pgx.Tx, current, now int64) (bool, error) {
		if revision > current {
			return false, nil // 아직 없는 세대는 승인할 수 없다.
		}
		// 차단을 만든 세대가 revision 이하이고 지금도 유효하면, 그 목록에 있던 바로 그 차단이다.
		tag, err := tx.Exec(ctx, `UPDATE ip_blocks SET active = false, until = $3
			WHERE site = $1 AND ip = $2 AND active AND revision <= $4`, s.site, ip, now, revision)
		released = err == nil && tag.RowsAffected() == 1
		return released, err
	})
	return released && err == nil, err
}

// change는 사이트 행을 잠그고 만료를 반영한 뒤 work를 실행한다. work는 잠근 시점의 revision과 시각을 받는다.
// 만료나 work로 차단 목록이 바뀌면 revision을 한 번 올린다. 끝난 뒤의 revision을 돌려준다.
func (s *ipStore) change(ctx context.Context, work func(ctx context.Context, tx pgx.Tx, revision, now int64) (bool, error)) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, ipStoreWait)
	defer cancel()
	var revision int64
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT revision FROM ip_sites WHERE site = $1 FOR UPDATE`, s.site).Scan(&revision); err != nil {
			return err
		}
		var now int64 // 잠금을 기다린 시간까지 반영하도록 잠근 뒤에 읽는다.
		if err := tx.QueryRow(ctx, `SELECT `+ipStoreClock).Scan(&now); err != nil {
			return err
		}
		now = s.now(now)
		expired, err := tx.Exec(ctx, `UPDATE ip_blocks SET active = false WHERE site = $1 AND active AND until <= $2`, s.site, now)
		if err != nil {
			return err
		}
		// 초기화할 때가 된 기록을 지운다. 밀린 기록이 많아도 기한을 넘기지 않게 나눠서 지운다.
		if _, err := tx.Exec(ctx, `DELETE FROM ip_blocks WHERE site = $1 AND ip IN (
			SELECT ip FROM ip_blocks WHERE site = $1 AND NOT active AND until <= $2 ORDER BY until LIMIT 1000)`,
			s.site, now-ipStoreReset); err != nil {
			return err
		}
		changed, err := work(ctx, tx, revision, now)
		if err != nil {
			return err
		}
		if !changed && expired.RowsAffected() == 0 {
			return nil
		}
		revision++
		_, err = tx.Exec(ctx, `UPDATE ip_sites SET revision = $2 WHERE site = $1`, s.site, revision)
		return err
	})
	if errors.Is(err, errIPStoreFull) {
		return 0, errIPStoreFull
	}
	if err != nil {
		return 0, errIPStoreFailed
	}
	return revision, nil
}

// ipStoreDuration은 직전 차단의 기간과 만료 시각으로 이번 차단 기간을 정한다. 직전 기록이 없으면 last는 0이다.
func ipStoreDuration(last, until, now int64) int64 {
	if last == 0 || now >= until+ipStoreReset {
		return ipStoreFirst
	}
	return min(last*2, ipStoreMost)
}

// ipStoreAddress는 IPv4로 매핑된 IPv6를 IPv4로 바꾸고 공개 주소만 받는다. 대역은 ipTrust와 같은 목록으로 가린다.
func ipStoreAddress(ip netip.Addr) (netip.Addr, error) {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || (ip.Is6() && !ipTrustGlobal6.Contains(ip)) ||
		slices.ContainsFunc(ipTrustReserved, func(p netip.Prefix) bool { return p.Contains(ip) }) {
		return netip.Addr{}, errIPStoreAddress
	}
	return ip, nil
}
