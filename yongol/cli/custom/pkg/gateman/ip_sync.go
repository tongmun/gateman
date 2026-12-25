package gateman

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ipSyncInterval   = time.Second       // 만료와 다른 파드의 갱신을 확인하는 주기이자 WAF 호출의 최소 간격
	ipSyncRefresh    = time.Minute       // 목록이 같아도 원격 유실에 대비해 다시 맞추는 주기
	ipSyncStale      = 3 * ipSyncRefresh // 마지막 성공이 이만큼 지나면 준비되지 않은 것으로 본다.
	ipSyncMaxBackoff = 16 * time.Second  // 실패 뒤 1초부터 두 배씩 늘리는 대기의 상한

	ipSyncBastionTimeout = 5 * time.Second
	ipSyncWAFTimeout     = 15 * time.Second

	ipSyncMaxLine  = 1 << 20 // LF를 포함한 요청 한 줄
	ipSyncMaxReply = 64
)

// ipSyncResult는 확인 한 번의 결과다. 원래 오류는 IP나 주소를 담을 수 있어 밖으로 내지 않는다.
type ipSyncResult int

const (
	ipSyncIdle ipSyncResult = iota // 바뀐 것이 없어 보내지 않음
	ipSyncDone
	ipSyncFailed
)

// ipSync는 임시 차단 목록을 Bastion과 WAF에 각각 맞춘다. 한쪽이 막히거나 실패해도 다른 쪽은 계속한다.
type ipSync struct {
	list      func(context.Context) (ipSnapshot, error) // Bastion 전용. WAF 정책 오류에 막히지 않는 조회로 바꿀 수 있다.
	read      func(context.Context) (ipSnapshot, error) // WAF 전용. WAF 대상 여부가 있어야 한다.
	dial      func(context.Context) (net.Conn, error)
	reconcile func(context.Context, func(context.Context) (ipSnapshot, error)) error // nil이면 WAF를 맞추지 않는다.

	bastion, waf ipSyncLane
}

// ipSyncLane은 대상 하나의 깨움 신호와 누계다.
type ipSyncLane struct {
	signal     chan struct{} // 크기 1. 몰린 신호는 하나로 합친다.
	ok, errors atomic.Uint64

	last               atomic.Pointer[time.Time] // 마지막 ipSyncDone의 시각. nil이면 성공한 적이 없다.
	stalled, recovered atomic.Uint64             // 장기 실패로 바뀐 수와 거기서 복구한 수
}

// fresh는 한 번 이상 성공했고 마지막 성공이 ipSyncStale보다 최근인지 본다.
func (l *ipSyncLane) fresh() bool {
	at := l.last.Load()
	return at != nil && time.Since(*at) < ipSyncStale
}

// newIPSync는 두 대상이 모두 read를 쓰게 한다. Bastion의 조회를 나누려면 run 전에 list를 바꾼다.
func newIPSync(socket string, read func(context.Context) (ipSnapshot, error), waf *ipWAF) *ipSync {
	s := &ipSync{list: read, read: read, dial: func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}
	if waf != nil {
		s.reconcile = waf.reconcile
	}
	s.bastion.signal = make(chan struct{}, 1)
	s.waf.signal = make(chan struct{}, 1)
	return s
}

// run은 ctx가 끝날 때까지 두 대상을 맞추고, 진행 중인 작업을 정리한 뒤 돌아온다.
func (s *ipSync) run(ctx context.Context) {
	var lanes sync.WaitGroup
	lanes.Go(func() { s.bastion.run(ctx, ipSyncBastionTimeout, false, s.bastionStep()) })
	if s.reconcile != nil {
		lanes.Go(func() { s.waf.run(ctx, ipSyncWAFTimeout, true, s.wafStep()) })
	}
	lanes.Wait()
}

// wake는 목록이 바뀌었음을 알린다. 기다리지 않는다.
func (s *ipSync) wake() {
	for _, signal := range []chan struct{}{s.bastion.signal, s.waf.signal} {
		select {
		case signal <- struct{}{}:
		default:
		}
	}
}

// totals의 오류 수에는 목록을 읽지 못한 경우도 들어간다. 종료로 중단된 작업은 세지 않는다.
func (s *ipSync) totals() (bastionOK, bastionErrors, wafOK, wafErrors uint64) {
	return s.bastion.ok.Load(), s.bastion.errors.Load(), s.waf.ok.Load(), s.waf.errors.Load()
}

// ready는 Bastion의 응답 확인과 WAF의 IPv4·IPv6 반영이 모두 최근에 성공했는지 본다. WAF가 없으면 거짓이다.
func (s *ipSync) ready() bool { return s.bastion.fresh() && s.waf.fresh() }

// alarms는 대상마다 장기 실패로 바뀐 수와 복구한 수를 돌려준다. 실패가 이어지는 동안 다시 세지 않는다.
func (s *ipSync) alarms() (bastionStalled, bastionRecovered, wafStalled, wafRecovered uint64) {
	return s.bastion.stalled.Load(), s.bastion.recovered.Load(), s.waf.stalled.Load(), s.waf.recovered.Load()
}

// run은 step을 매초, 그리고 신호가 오면 바로 부른다. paced이면 보낸 뒤 1초 동안 신호로 앞당기지 않는다.
// 실패한 뒤의 대기도 신호로 앞당기지 않는다. 그동안 온 신호는 남아 있다가 대기가 끝난 뒤 처리된다.
// ipSyncIdle은 원격을 확인하지 않았으므로 성공 시각을 바꾸지 않는다.
func (l *ipSyncLane) run(ctx context.Context, timeout time.Duration, paced bool, step func(context.Context) ipSyncResult) {
	var backoff time.Duration
	since, stalled := time.Now(), false // 성공한 적이 없으면 시작 시각부터 장기 실패를 잰다.
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, timeout)
		result := step(attempt)
		cancel()

		wait, signal := ipSyncInterval, l.signal
		if result == ipSyncFailed {
			if ctx.Err() != nil {
				return
			}
			l.errors.Add(1)
			if !stalled && time.Since(since) >= ipSyncStale {
				stalled = true
				l.stalled.Add(1)
			}
			backoff = min(max(2*backoff, ipSyncInterval), ipSyncMaxBackoff)
			wait, signal = backoff, nil
		} else {
			backoff = 0
			if result == ipSyncDone {
				now := time.Now()
				since = now
				l.last.Store(&now)
				l.ok.Add(1)
				if stalled {
					stalled = false
					l.recovered.Add(1)
				}
				if paced {
					signal = nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-signal:
		case <-time.After(wait):
		}
	}
}

// bastionStep은 보낼 내용이 마지막으로 확인받은 내용과 다르거나 1분이 지났으면 전체 목록을 보낸다.
// 개정 번호가 그대로여도 만료로 목록이 줄면 내용이 달라진다.
func (s *ipSync) bastionStep() func(context.Context) ipSyncResult {
	var sent []byte
	var at time.Time // 영이면 원격 상태를 모른다.
	return func(ctx context.Context) ipSyncResult {
		snapshot, err := s.list(ctx)
		if err != nil {
			return ipSyncFailed
		}
		line, err := json.Marshal(snapshot)
		if err != nil || len(line)+1 > ipSyncMaxLine {
			return ipSyncFailed
		}
		line = append(line, '\n')
		if !at.IsZero() && bytes.Equal(line, sent) && time.Since(at) < ipSyncRefresh {
			return ipSyncIdle
		}
		at = time.Time{} // 응답만 잃었을 수 있으므로 실패하면 이전 내용으로 돌아와도 다시 보낸다.
		if !s.exchange(ctx, line, snapshot.Revision) {
			return ipSyncFailed
		}
		sent, at = line, time.Now()
		return ipSyncDone
	}
}

// exchange는 연결 하나로 한 줄을 보내고, 같은 개정 번호의 응답 한 줄을 받았는지 돌려준다.
func (s *ipSync) exchange(ctx context.Context, line []byte, revision int64) bool {
	conn, err := s.dial(ctx)
	if err != nil {
		return false
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })() // 기한과 취소가 읽기와 쓰기를 끊는다.

	if _, err := conn.Write(line); err != nil {
		return false
	}
	reply, err := bufio.NewReaderSize(conn, ipSyncMaxReply).ReadSlice('\n')
	return err == nil && string(reply) == `{"revision":`+strconv.FormatInt(revision, 10)+"}\n"
}

// wafStep은 WAF 대상 IP의 집합이 바뀌었거나 1분이 지났을 때만 WAF를 부른다.
// 짧은 차단만 바뀌거나 기한만 늘면 부르지 않는다.
func (s *ipSync) wafStep() func(context.Context) ipSyncResult {
	var applied []string
	var at time.Time // 영이면 원격 상태를 모른다.
	return func(ctx context.Context) ipSyncResult {
		snapshot, err := s.read(ctx)
		if err != nil {
			return ipSyncFailed
		}
		targets := ipSyncTargets(snapshot)
		if !at.IsZero() && slices.Equal(targets, applied) && time.Since(at) < ipSyncRefresh {
			return ipSyncIdle
		}
		at = time.Time{}
		// reconcile은 IPv4와 IPv6 세트에서 목록을 따로 읽는다. 그사이 대상이 바뀌었으면
		// 두 세트가 서로 다른 목록을 반영했을 수 있으므로 다음 확인에서 다시 맞춘다.
		stable := true
		err = s.reconcile(ctx, func(ctx context.Context) (ipSnapshot, error) {
			latest, err := s.read(ctx)
			if err == nil && !slices.Equal(ipSyncTargets(latest), targets) {
				stable = false
			}
			return latest, err
		})
		if err != nil {
			return ipSyncFailed
		}
		if stable {
			applied, at = targets, time.Now()
		}
		return ipSyncDone
	}
}

// ipSyncTargets는 WAF에 올릴 IP만 목록의 순서대로 고른다.
func ipSyncTargets(snapshot ipSnapshot) []string {
	var targets []string
	for _, entry := range snapshot.Entries {
		if entry.WAF {
			targets = append(targets, entry.IP)
		}
	}
	return targets
}
