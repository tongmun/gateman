package gateman

import (
	"errors"
	"slices"
	"sync"
	"time"
)

const firstRestriction = time.Minute

var (
	errLedgerInvalid = errors.New("gateman: 장부 설정 또는 대상이 유효하지 않음")
	errLedgerFull    = errors.New("gateman: 장부 또는 발행 대기 용량이 참")
	errStaleRelease  = errors.New("gateman: 해제 요청이 현재 제한과 일치하지 않음")
	errApproval      = errors.New("gateman: 해제 승인이 유효하지 않음")
)

// subject는 서비스별로 분리한 가명 IP다.
type subject struct {
	site string
	id   uint64
}

// restriction의 generation은 장부 전체에서 재사용하지 않는다.
type restriction struct {
	generation, policy uint64
	until              time.Time
	event              uint64 // 제한을 만든 사건
}

type ledgerEntry struct {
	restriction
	duration time.Duration
	releases int // 위반 단계가 초기화될 때까지 누적한 조기 해제 횟수
}

// approval은 제한 한 건에 대한 운영자의 조기 해제 승인이다. 영값은 아무것도 허용하지 않는다.
type approval struct {
	approved   bool      // 운영자가 실제로 승인함
	authorized bool      // 승인자에게 현재 정책상 해제 권한이 있음
	subject    subject   // 승인한 대상
	generation uint64    // 승인한 제한의 세대
	policy     uint64    // 승인한 제한을 만든 당시의 정책 버전
	until      time.Time // 승인 기한. 이 시각부터 무효다.
	limit      int       // 대상의 누적 조기 해제 횟수 상한
}

// permits는 장부에 있는 현재 제한 e를 기준으로 승인을 확인한다.
func (a approval) permits(s subject, e ledgerEntry, now time.Time) bool {
	return a.approved && a.authorized && a.subject == s &&
		a.generation == e.generation && a.policy == e.policy &&
		now.Before(a.until) && e.releases < a.limit
}

type ledgerEvent struct {
	subject subject
	event   uint64
}

// ledgerNotice는 발행 대기 기록이다. 수신자는 id로 중복을 거른다.
type ledgerNotice struct {
	id          uint64
	subject     subject
	restriction restriction
	released    bool
}

// ledger는 합성 자료용 메모리 장부다. 상태 변경과 발행 대기 기록을 한 잠금 안에서 남긴다.
type ledger struct {
	mu          sync.Mutex
	clock       func() time.Time
	capacity    int
	capDuration time.Duration
	resetAfter  time.Duration

	entries    map[subject]ledgerEntry
	generation uint64

	pending  []ledgerNotice
	noticeID uint64

	// 최근 사건만 capacity개까지 기억한다. 차면 가장 오래된 것부터 잊는다.
	seen  map[ledgerEvent]struct{}
	order []ledgerEvent
	next  int
}

func newLedger(clock func() time.Time, capacity int, capDuration, resetAfter time.Duration) *ledger {
	return &ledger{
		clock:       clock,
		capacity:    capacity,
		capDuration: capDuration,
		resetAfter:  resetAfter,
		entries:     make(map[subject]ledgerEntry),
		seen:        make(map[ledgerEvent]struct{}),
	}
}

// record는 유효한 제한이 있으면 그대로 반환한다. 없으면 확정된 새 사건만 제한으로 만든다.
// 용량이 차면 아무것도 바꾸지 않으므로 같은 사건을 다시 제출할 수 있다.
// 확정된 사건은 제한이 유효한 동안에도 사건 번호와 정책 버전이 있어야 한다.
func (l *ledger) record(s subject, event, policy uint64, confirmed bool) (restriction, error) {
	if !l.valid(s) || (confirmed && (event == 0 || policy == 0)) {
		return restriction{}, errLedgerInvalid
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.clock()
	key := ledgerEvent{s, event}
	e, exists := l.entries[s]
	if now.Before(e.until) {
		l.remember(key) // 차단 중 사건이 만료 뒤 다시 전달돼도 재위반으로 세지 않는다.
		return e.restriction, nil
	}
	_, duplicate := l.seen[key]
	if !confirmed || duplicate || (exists && e.event == event) {
		return restriction{}, nil
	}

	if !exists && len(l.entries) >= l.capacity {
		l.sweep(now)
	}
	if (!exists && len(l.entries) >= l.capacity) || len(l.pending) >= l.capacity {
		return restriction{}, errLedgerFull
	}

	duration, releases := min(firstRestriction, l.capDuration), 0
	if exists && !l.resettable(e, now) {
		releases = e.releases
		duration = l.capDuration
		if e.duration <= l.capDuration/2 {
			duration = e.duration * 2
		}
	}
	l.generation++
	e = ledgerEntry{
		restriction: restriction{
			generation: l.generation,
			policy:     policy,
			until:      now.Add(duration),
			event:      event,
		},
		duration: duration,
		releases: releases,
	}
	l.entries[s] = e
	l.remember(key)
	l.enqueue(s, e.restriction, false)
	return e.restriction, nil
}

// current는 유효한 제한을 반환한다. 만료·해제됐거나 없으면 영값이다.
func (l *ledger) current(s subject) (restriction, error) {
	if !l.valid(s) {
		return restriction{}, errLedgerInvalid
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if e := l.entries[s]; l.clock().Before(e.until) {
		return e.restriction, nil
	}
	return restriction{}, nil
}

// release는 유효한 제한의 세대와 생성 당시 정책 버전이 모두 맞을 때만 조기 해제한다.
// 승인이 바로 그 제한에 대한 것인지와 권한·대상·기한·해제 횟수 상한도 같은 잠금 안에서 다시 확인한다.
// 위반 단계는 유지한다.
func (l *ledger) release(s subject, generation, policy uint64, a approval) error {
	if !l.valid(s) {
		return errLedgerInvalid
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.clock()
	e := l.entries[s]
	if !now.Before(e.until) || e.generation != generation || e.policy != policy {
		return errStaleRelease
	}
	if !a.permits(s, e, now) {
		return errApproval
	}
	e.until = now
	e.releases++
	l.entries[s] = e
	// 대기 용량이 차도 해제는 막지 않는다. 그동안 새 제한이 생기지 않으므로
	// 추가되는 해제 기록은 유효한 제한 수(capacity 이하)를 넘지 않는다.
	l.enqueue(s, e.restriction, true)
	return nil
}

// unpublished는 발행 대기 기록의 사본을 오래된 순으로 반환한다.
// acknowledge 전까지 남으므로 같은 기록이 여러 번 전달될 수 있다.
func (l *ledger) unpublished() []ledgerNotice {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.pending)
}

// acknowledge는 발행을 마친 기록을 지운다. 이미 지운 번호는 무시한다.
func (l *ledger) acknowledge(id uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending = slices.DeleteFunc(l.pending, func(n ledgerNotice) bool { return n.id == id })
}

func (l *ledger) valid(s subject) bool {
	return l.clock != nil && l.capacity > 0 && l.capDuration > 0 && l.resetAfter > 0 && s.site != "" && s.id != 0
}

// 아래 메서드는 잠금을 쥔 채 호출한다.

func (l *ledger) resettable(e ledgerEntry, now time.Time) bool {
	return !now.Before(e.until.Add(l.resetAfter))
}

func (l *ledger) sweep(now time.Time) {
	for s, e := range l.entries {
		if l.resettable(e, now) {
			delete(l.entries, s)
		}
	}
}

func (l *ledger) enqueue(s subject, r restriction, released bool) {
	l.noticeID++
	l.pending = append(l.pending, ledgerNotice{l.noticeID, s, r, released})
}

func (l *ledger) remember(key ledgerEvent) {
	if _, ok := l.seen[key]; ok {
		return
	}
	if len(l.order) < l.capacity {
		l.order = append(l.order, key)
	} else {
		delete(l.seen, l.order[l.next])
		l.order[l.next] = key
		l.next = (l.next + 1) % l.capacity
	}
	l.seen[key] = struct{}{}
}
