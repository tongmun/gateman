package gateman

import (
	"errors"
	"sync"
	"testing"
	"time"
)

type ledgerClock struct{ now time.Time }

func (c *ledgerClock) read() time.Time { return c.now }

var ledgerSubject = subject{site: "synthetic-a", id: 1}

func testLedger(capacity int, capDuration, resetAfter time.Duration) (*ledger, *ledgerClock) {
	c := &ledgerClock{now: time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)}
	return newLedger(c.read, capacity, capDuration, resetAfter), c
}

func mustRecord(t *testing.T, l *ledger, s subject, event uint64) restriction {
	t.Helper()
	r, err := l.record(s, event, 7, true)
	if err != nil {
		t.Fatalf("사건 %d 기록 실패: %v", event, err)
	}
	return r
}

// approve는 제한 r에 대해 모든 조건을 충족한 합성 승인이다.
func approve(l *ledger, s subject, r restriction) approval {
	return approval{
		approved:   true,
		authorized: true,
		subject:    s,
		generation: r.generation,
		policy:     r.policy,
		until:      l.clock().Add(time.Minute),
		limit:      10,
	}
}

func wantCurrent(t *testing.T, l *ledger, s subject, want restriction) {
	t.Helper()
	got, err := l.current(s)
	if err != nil || got != want {
		t.Fatalf("현재 제한 = %+v, %v; 기대 %+v", got, err, want)
	}
}

func TestLedgerDoublesUpToCapThenResets(t *testing.T) {
	l, c := testLedger(100, 5*time.Minute, time.Hour)
	var last restriction
	for i, want := range []time.Duration{1, 2, 4, 5, 5} {
		last = mustRecord(t, l, ledgerSubject, uint64(i+1))
		if got := last.until.Sub(c.now); got != want*time.Minute {
			t.Fatalf("%d번째 제한 = %v, 기대 %v", i+1, got, want*time.Minute)
		}
		c.now = last.until // 만료 시각부터 비활성이다.
		wantCurrent(t, l, ledgerSubject, restriction{})
	}

	c.now = last.until.Add(time.Hour - time.Nanosecond)
	last = mustRecord(t, l, ledgerSubject, 10)
	if got := last.until.Sub(c.now); got != 5*time.Minute {
		t.Fatalf("초기화 직전 제한 = %v", got)
	}
	c.now = last.until.Add(time.Hour)
	if got := mustRecord(t, l, ledgerSubject, 11).until.Sub(c.now); got != time.Minute {
		t.Fatalf("초기화 뒤 제한 = %v", got)
	}
}

func TestLedgerCapBelowFirstRestriction(t *testing.T) {
	l, c := testLedger(10, 30*time.Second, time.Hour)
	if got := mustRecord(t, l, ledgerSubject, 1).until.Sub(c.now); got != 30*time.Second {
		t.Fatalf("제한 = %v", got)
	}
}

func TestLedgerActiveRestrictionUnchanged(t *testing.T) {
	l, c := testLedger(200, time.Hour, time.Hour)
	first := mustRecord(t, l, ledgerSubject, 1)
	c.now = c.now.Add(30 * time.Second)
	for event := uint64(2); event <= 100; event++ {
		got, err := l.record(ledgerSubject, event, 8, event%2 == 0)
		if err != nil || got != first {
			t.Fatalf("차단 중 제한이 바뀜: %+v, %v", got, err)
		}
	}
	if n := len(l.unpublished()); n != 1 {
		t.Fatalf("발행 대기 = %d", n)
	}
}

func TestLedgerUnconfirmedThenConfirmed(t *testing.T) {
	l, _ := testLedger(10, time.Hour, time.Hour)
	got, err := l.record(ledgerSubject, 1, 7, false)
	if err != nil || got != (restriction{}) || len(l.unpublished()) != 0 {
		t.Fatalf("미확정 사건이 제한을 만듦: %+v, %v", got, err)
	}
	if mustRecord(t, l, ledgerSubject, 1) == (restriction{}) {
		t.Fatal("나중에 확정된 사건이 무시됨")
	}
}

func TestLedgerIgnoresRedeliveredEvents(t *testing.T) {
	l, c := testLedger(10, time.Hour, time.Hour)
	first := mustRecord(t, l, ledgerSubject, 1)
	mustRecord(t, l, ledgerSubject, 2) // 차단 중 사건
	c.now = first.until
	for _, event := range []uint64{1, 2} {
		if got := mustRecord(t, l, ledgerSubject, event); got != (restriction{}) {
			t.Fatalf("사건 %d 재전달이 제한을 만듦: %+v", event, got)
		}
	}
	if got := mustRecord(t, l, ledgerSubject, 3).until.Sub(c.now); got != 2*time.Minute {
		t.Fatalf("새 위반의 제한 = %v", got)
	}
}

func TestLedgerSeparatesSitesAndSubjects(t *testing.T) {
	l, c := testLedger(10, time.Hour, time.Hour)
	first := mustRecord(t, l, ledgerSubject, 1)
	c.now = first.until
	second := mustRecord(t, l, ledgerSubject, 2)

	for _, other := range []subject{{"synthetic-b", 1}, {"synthetic-a", 2}} {
		wantCurrent(t, l, other, restriction{})
		if got := mustRecord(t, l, other, 2).until.Sub(c.now); got != time.Minute {
			t.Fatalf("%+v의 첫 제한 = %v", other, got)
		}
	}
	wantCurrent(t, l, ledgerSubject, second)
}

func TestLedgerReleaseChecksGenerationAndPolicy(t *testing.T) {
	l, c := testLedger(10, time.Hour, time.Hour)
	first := mustRecord(t, l, ledgerSubject, 1)

	for _, try := range []struct {
		s                  subject
		generation, policy uint64
	}{
		{ledgerSubject, first.generation + 1, first.policy},
		{ledgerSubject, first.generation, first.policy + 1},
		{subject{"synthetic-b", 1}, first.generation, first.policy},
	} {
		a := approve(l, try.s, restriction{generation: try.generation, policy: try.policy})
		if err := l.release(try.s, try.generation, try.policy, a); !errors.Is(err, errStaleRelease) {
			t.Fatalf("불일치 해제 %+v = %v", try, err)
		}
	}
	wantCurrent(t, l, ledgerSubject, first)

	c.now = c.now.Add(10 * time.Second)
	if err := l.release(ledgerSubject, first.generation, first.policy, approve(l, ledgerSubject, first)); err != nil {
		t.Fatal(err)
	}
	wantCurrent(t, l, ledgerSubject, restriction{})
	if err := l.release(ledgerSubject, first.generation, first.policy, approve(l, ledgerSubject, first)); !errors.Is(err, errStaleRelease) {
		t.Fatalf("중복 해제 = %v", err)
	}

	second := mustRecord(t, l, ledgerSubject, 2)
	if got := second.until.Sub(c.now); got != 2*time.Minute {
		t.Fatalf("해제 뒤 재위반의 제한 = %v", got)
	}
	if err := l.release(ledgerSubject, first.generation, first.policy, approve(l, ledgerSubject, first)); !errors.Is(err, errStaleRelease) {
		t.Fatalf("늦은 해제 = %v", err)
	}
	wantCurrent(t, l, ledgerSubject, second)

	c.now = second.until
	if err := l.release(ledgerSubject, second.generation, second.policy, approve(l, ledgerSubject, second)); !errors.Is(err, errStaleRelease) {
		t.Fatalf("만료 뒤 해제 = %v", err)
	}
}

func TestLedgerReleaseRequiresApproval(t *testing.T) {
	l, c := testLedger(10, time.Hour, time.Hour)
	r := mustRecord(t, l, ledgerSubject, 1)
	for _, try := range []struct {
		name   string
		change func(*approval)
	}{
		{"영값", func(a *approval) { *a = approval{} }},
		{"승인 없음", func(a *approval) { a.approved = false }},
		{"권한 없음", func(a *approval) { a.authorized = false }},
		{"다른 서비스", func(a *approval) { a.subject.site = "synthetic-b" }},
		{"다른 주체", func(a *approval) { a.subject.id++ }},
		{"기한 없음", func(a *approval) { a.until = time.Time{} }},
		{"기한 도달", func(a *approval) { a.until = c.now }},
		{"상한 없음", func(a *approval) { a.limit = 0 }},
	} {
		t.Run(try.name, func(t *testing.T) {
			a := approve(l, ledgerSubject, r)
			try.change(&a)
			if err := l.release(ledgerSubject, r.generation, r.policy, a); !errors.Is(err, errApproval) {
				t.Fatalf("해제 = %v", err)
			}
			wantCurrent(t, l, ledgerSubject, r)
			if n := len(l.unpublished()); n != 1 {
				t.Fatalf("발행 대기 = %d", n)
			}
		})
	}
	// 거절된 시도는 해제 횟수에 들지 않는다.
	a := approve(l, ledgerSubject, r)
	a.limit = 1
	if err := l.release(ledgerSubject, r.generation, r.policy, a); err != nil {
		t.Fatal(err)
	}
}

func TestLedgerApprovalBoundToOneRestriction(t *testing.T) {
	l, _ := testLedger(10, time.Hour, time.Hour)
	first := mustRecord(t, l, ledgerSubject, 1)
	old := approve(l, ledgerSubject, first)
	if err := l.release(ledgerSubject, first.generation, first.policy, old); err != nil {
		t.Fatal(err)
	}
	second, err := l.record(ledgerSubject, 2, first.policy+1, true)
	if err != nil || second.generation == first.generation || second.policy == first.policy {
		t.Fatalf("새 제한 = %+v, %v", second, err)
	}

	// 해제 인자는 모두 현재 제한과 맞다. 승인만 이전 제한의 값을 담고 있다.
	for _, try := range []struct {
		name               string
		generation, policy uint64
	}{
		{"옛 승인", old.generation, old.policy},
		{"옛 세대", old.generation, second.policy},
		{"옛 정책", second.generation, old.policy},
	} {
		t.Run(try.name, func(t *testing.T) {
			a := old
			a.generation, a.policy = try.generation, try.policy
			if err := l.release(ledgerSubject, second.generation, second.policy, a); !errors.Is(err, errApproval) {
				t.Fatalf("해제 = %v", err)
			}
			wantCurrent(t, l, ledgerSubject, second)
			if n := len(l.unpublished()); n != 3 {
				t.Fatalf("발행 대기 = %d", n)
			}
		})
	}

	if err := l.release(ledgerSubject, second.generation, second.policy, approve(l, ledgerSubject, second)); err != nil {
		t.Fatalf("새 승인의 해제 = %v", err)
	}
}

func TestLedgerReleaseLimitCountsUntilReset(t *testing.T) {
	l, c := testLedger(10, time.Hour, time.Hour)
	release := func(r restriction, limit int) error {
		a := approve(l, ledgerSubject, r)
		a.limit = limit
		return l.release(ledgerSubject, r.generation, r.policy, a)
	}

	if err := release(mustRecord(t, l, ledgerSubject, 1), 1); err != nil {
		t.Fatal(err)
	}
	second := mustRecord(t, l, ledgerSubject, 2)
	if err := release(second, 1); !errors.Is(err, errApproval) {
		t.Fatalf("상한에 도달한 해제 = %v", err)
	}
	wantCurrent(t, l, ledgerSubject, second)
	if err := release(second, 2); err != nil {
		t.Fatalf("상한 안의 해제 = %v", err)
	}

	c.now = c.now.Add(time.Hour)
	if err := release(mustRecord(t, l, ledgerSubject, 3), 1); err != nil {
		t.Fatalf("초기화 뒤 해제 = %v", err)
	}
}

func TestLedgerPublishesUntilAcknowledged(t *testing.T) {
	l, _ := testLedger(10, time.Hour, time.Hour)
	r := mustRecord(t, l, ledgerSubject, 1)
	if err := l.release(ledgerSubject, r.generation, r.policy, approve(l, ledgerSubject, r)); err != nil {
		t.Fatal(err)
	}

	got := l.unpublished()
	if len(got) != 2 || got[0].released || !got[1].released || got[0].id == got[1].id ||
		got[0].subject != ledgerSubject || got[0].restriction != r || got[1].restriction.generation != r.generation {
		t.Fatalf("발행 대기 = %+v", got)
	}
	first, second := got[0], got[1]
	got[0].id = 999 // 사본을 고쳐도 장부는 그대로다.
	if again := l.unpublished(); len(again) != 2 || again[0] != first {
		t.Fatalf("확인 전 재조회 = %+v", again)
	}

	l.acknowledge(first.id)
	l.acknowledge(first.id)
	if rest := l.unpublished(); len(rest) != 1 || rest[0] != second {
		t.Fatalf("확인 뒤 발행 대기 = %+v", rest)
	}
}

func TestLedgerFullPendingRejectsOnlyNewRestrictions(t *testing.T) {
	l, _ := testLedger(1, time.Hour, time.Hour)
	r := mustRecord(t, l, ledgerSubject, 1)
	if err := l.release(ledgerSubject, r.generation, r.policy, approve(l, ledgerSubject, r)); err != nil {
		t.Fatalf("대기 용량이 찬 상태의 해제 = %v", err)
	}
	if got, err := l.record(ledgerSubject, 2, 7, true); !errors.Is(err, errLedgerFull) || got != (restriction{}) {
		t.Fatalf("대기 용량 초과 = %+v, %v", got, err)
	}
	wantCurrent(t, l, ledgerSubject, restriction{})

	for _, n := range l.unpublished() {
		l.acknowledge(n.id)
	}
	if mustRecord(t, l, ledgerSubject, 2) == (restriction{}) {
		t.Fatal("거절됐던 사건을 다시 제출할 수 없음")
	}
}

func TestLedgerFullEntriesReclaimedAfterReset(t *testing.T) {
	l, c := testLedger(1, time.Hour, time.Hour)
	first := mustRecord(t, l, ledgerSubject, 1)
	l.acknowledge(l.unpublished()[0].id)
	other := subject{"synthetic-b", 2}

	c.now = first.until.Add(time.Hour - time.Nanosecond)
	if _, err := l.record(other, 2, 7, true); !errors.Is(err, errLedgerFull) {
		t.Fatalf("초기화 전 용량 초과 = %v", err)
	}
	c.now = first.until.Add(time.Hour)
	if got := mustRecord(t, l, other, 2); got.generation <= first.generation {
		t.Fatalf("세대가 재사용됨: %+v", got)
	}
}

func TestLedgerRememberIsBounded(t *testing.T) {
	l, _ := testLedger(3, time.Hour, time.Hour)
	for event := uint64(1); event <= 100; event++ {
		mustRecord(t, l, ledgerSubject, event)
	}
	if len(l.seen) != 3 || len(l.order) != 3 {
		t.Fatalf("기억한 사건 = %d, %d", len(l.seen), len(l.order))
	}
	for event := uint64(98); event <= 100; event++ {
		if _, ok := l.seen[ledgerEvent{ledgerSubject, event}]; !ok {
			t.Fatalf("최근 사건 %d을 잊음", event)
		}
	}
}

func TestLedgerConcurrentRecordRaisesOneStep(t *testing.T) {
	l, c := testLedger(200, time.Hour, time.Hour)
	for round, want := range []time.Duration{time.Minute, 2 * time.Minute} {
		var wg sync.WaitGroup
		results := make([]restriction, 50)
		errs := make([]error, len(results))
		for i := range results {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				results[i], errs[i] = l.record(ledgerSubject, uint64(round*100+i+1), 7, true)
			}(i)
		}
		wg.Wait()
		for i, r := range results {
			if errs[i] != nil || r != results[0] || r.until.Sub(c.now) != want {
				t.Fatalf("동시 기록 %d = %+v, %v", i, r, errs[i])
			}
		}
		if n := len(l.unpublished()); n != round+1 {
			t.Fatalf("발행 대기 = %d", n)
		}
		c.now = results[0].until
	}
}

func TestLedgerConcurrentReleaseOnce(t *testing.T) {
	l, _ := testLedger(10, time.Hour, time.Hour)
	r := mustRecord(t, l, ledgerSubject, 1)
	var wg sync.WaitGroup
	errs := make([]error, 50)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = l.release(ledgerSubject, r.generation, r.policy, approve(l, ledgerSubject, r))
		}(i)
	}
	wg.Wait()
	succeeded := 0
	for _, err := range errs {
		if err == nil {
			succeeded++
		} else if !errors.Is(err, errStaleRelease) {
			t.Fatal(err)
		}
	}
	if succeeded != 1 || len(l.unpublished()) != 2 {
		t.Fatalf("해제 성공 = %d, 발행 대기 = %d", succeeded, len(l.unpublished()))
	}
}

func TestLedgerRejectsInvalidSettings(t *testing.T) {
	clock := func() time.Time { return time.Unix(0, 0) }
	valid := newLedger(clock, 1, time.Hour, time.Hour)
	for name, try := range map[string]struct {
		l *ledger
		s subject
	}{
		"시계 없음":   {newLedger(nil, 1, time.Hour, time.Hour), ledgerSubject},
		"용량 없음":   {newLedger(clock, 0, time.Hour, time.Hour), ledgerSubject},
		"상한 없음":   {newLedger(clock, 1, 0, time.Hour), ledgerSubject},
		"초기화 없음":  {newLedger(clock, 1, time.Hour, 0), ledgerSubject},
		"서비스 미지정": {valid, subject{id: 1}},
		"주체 미지정":  {valid, subject{site: "synthetic-a"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, recordErr := try.l.record(try.s, 1, 7, true)
			_, currentErr := try.l.current(try.s)
			releaseErr := try.l.release(try.s, 1, 7, approve(valid, try.s, restriction{generation: 1, policy: 7}))
			for _, err := range []error{recordErr, currentErr, releaseErr} {
				if !errors.Is(err, errLedgerInvalid) {
					t.Fatalf("오류 = %v", err)
				}
			}
		})
	}

	rejectZero := func() {
		t.Helper()
		for _, try := range []struct{ event, policy uint64 }{{0, 7}, {1, 0}, {0, 0}} {
			got, err := valid.record(ledgerSubject, try.event, try.policy, true)
			if !errors.Is(err, errLedgerInvalid) || got != (restriction{}) {
				t.Fatalf("확정 사건 %+v = %+v, %v", try, got, err)
			}
		}
	}
	rejectZero()
	wantCurrent(t, valid, ledgerSubject, restriction{})
	r := mustRecord(t, valid, ledgerSubject, 1) // 거절된 사건 번호는 소모되지 않는다.
	if r == (restriction{}) {
		t.Fatal("거절됐던 사건을 다시 제출할 수 없음")
	}
	rejectZero() // 제한이 유효한 동안에도 거절한다.
	wantCurrent(t, valid, ledgerSubject, r)
}
