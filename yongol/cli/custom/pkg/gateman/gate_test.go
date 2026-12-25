package gateman

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"gateman/pkg/hacker"

	tm "github.com/tangine/tangine/go/pkg/tangine"
)

// gateBench는 합성 시계로 실제 장부와 대기열을 묶는다.
type gateBench struct {
	*gate
	now time.Time
}

func newGateBench(enforce bool) *gateBench {
	b := &gateBench{now: time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)}
	clock := func() time.Time { return b.now }
	b.gate = newGate(
		newLedger(clock, 16, 24*time.Hour, time.Hour),
		newQueue(8, 2, 8, time.Minute, clock),
		enforce,
	)
	return b
}

// brokenLedger는 장부 장애를 흉내 낸다. down이면 조회부터, 아니면 기록만 실패한다.
type brokenLedger struct {
	down    bool
	records int
}

var errGateLedger = errors.New("합성 장부 장애")

func (l *brokenLedger) current(subject) (restriction, error) {
	if l.down {
		return restriction{}, errGateLedger
	}
	return restriction{}, nil
}

func (l *brokenLedger) record(subject, uint64, uint64, bool) (restriction, error) {
	l.records++
	return restriction{}, errGateLedger
}

// normalRequest는 등록 PC의 정상 저위험 조회다.
func normalRequest(event uint64) observation {
	return observation{
		event: event, ip: 101, policy: 1,
		service: serviceTongmun, actor: actorPC,
		registeredIP: true, google: true, secondFactor: true, authorized: true,
		within: true, policyValid: true, clockValid: true,
		read: true, known: true,
	}
}

func requestWith(event uint64, change func(*observation)) observation {
	o := normalRequest(event)
	change(&o)
	return o
}

func TestGateAccessAndAbsoluteLimits(t *testing.T) {
	desk := func(o *observation) {
		o.actor, o.google, o.secondFactor, o.mutualTLS = actorDesk, false, false, true
	}
	phone := func(o *observation) {
		o.actor, o.registeredIP, o.mobileRoute, o.device = actorPhone, false, true, true
	}
	cases := []struct {
		name   string
		base   func(*observation)
		change func(*observation)
		want   bool
	}{
		{"PC 정상", nil, nil, true},
		{"PC 미등록 IP", nil, func(o *observation) { o.registeredIP = false }, false},
		{"PC Google 없음", nil, func(o *observation) { o.google = false }, false},
		{"PC 2FA 없음", nil, func(o *observation) { o.secondFactor = false }, false},
		{"PC가 휴대폰 경로 사용", nil, func(o *observation) { o.mobileRoute = true }, false},
		{"책상토문 정상", desk, nil, true},
		{"책상토문 미등록 IP", desk, func(o *observation) { o.registeredIP = false }, false},
		{"책상토문 mTLS 없음", desk, func(o *observation) { o.mutualTLS = false }, false},
		{"휴대폰 미등록 IP 정상", phone, nil, true},
		{"휴대폰 일반 경로", phone, func(o *observation) { o.mobileRoute = false }, false},
		{"휴대폰 Google 없음", phone, func(o *observation) { o.google = false }, false},
		{"휴대폰 2FA 없음", phone, func(o *observation) { o.secondFactor = false }, false},
		{"휴대폰 기기 미확인", phone, func(o *observation) { o.device = false }, false},
		{"권한 없음", nil, func(o *observation) { o.authorized = false }, false},
		{"예정 작업도 절대 한도 초과", nil, func(o *observation) { o.within, o.scheduled = false, true }, false},
		{"주체 종류 모름", nil, func(o *observation) { o.actor = 0 }, false},
		{"서비스 모름", nil, func(o *observation) { o.service = 0 }, false},
	}
	for _, enforce := range []bool{false, true} {
		for _, c := range cases {
			name := "관찰/" + c.name
			if enforce {
				name = "집행/" + c.name
			}
			t.Run(name, func(t *testing.T) {
				o := normalRequest(1)
				if c.base != nil {
					c.base(&o)
				}
				if c.change != nil {
					c.change(&o)
				}
				if v := newGateBench(enforce).check(o); v.allowed != c.want {
					t.Fatalf("allowed=%v, 기대=%v: %+v", v.allowed, c.want, v)
				}
			})
		}
	}
}

func TestGateProbeRestriction(t *testing.T) {
	b := newGateBench(true)
	start := b.now
	probe := func(o *observation) { o.probe = true }

	first := b.check(requestWith(1, probe))
	if first.allowed || !first.until.Equal(start.Add(time.Minute)) {
		t.Fatalf("첫 탐색은 1분 제한이어야 한다: %+v", first)
	}

	// 제한 중 재위반은 만료 시각과 단계를 바꾸지 않는다.
	b.now = start.Add(30 * time.Second)
	for event := uint64(2); event < 12; event++ {
		if v := b.check(requestWith(event, probe)); v.allowed || !v.until.Equal(first.until) {
			t.Fatalf("제한 중 재위반이 만료를 바꿨다: %+v", v)
		}
	}
	if v := b.check(normalRequest(12)); v.allowed || !v.until.Equal(first.until) {
		t.Fatalf("제한 중 요청이 통과했다: %+v", v)
	}

	b.now = start.Add(61 * time.Second)
	if v := b.check(normalRequest(13)); !v.allowed || !v.until.IsZero() {
		t.Fatalf("만료 뒤 복구되지 않았다: %+v", v)
	}

	b.now = start.Add(2 * time.Minute)
	if v := b.check(requestWith(14, probe)); v.allowed || !v.until.Equal(start.Add(4*time.Minute)) {
		t.Fatalf("두 번째 위반은 2분 제한이어야 한다: %+v", v)
	}
}

func TestGateProbeRedeliveredAfterExpiry(t *testing.T) {
	b := newGateBench(true)
	start := b.now
	probe := func(o *observation) { o.probe = true }

	first := b.check(requestWith(1, probe))
	b.now = start.Add(30 * time.Second)
	if v := b.check(requestWith(2, probe)); v.allowed || v.err != nil || !v.until.Equal(first.until) {
		t.Fatalf("제한 중 탐색이 만료를 바꿨다: %+v", v)
	}

	b.now = start.Add(61 * time.Second)
	for _, event := range []uint64{1, 2} {
		if v := b.check(requestWith(event, probe)); v.allowed || v.err != nil || !v.until.IsZero() {
			t.Fatalf("사건 %d 재전달이 제한을 만들었다: %+v", event, v)
		}
	}
	if v := b.check(requestWith(3, probe)); !v.until.Equal(b.now.Add(2 * time.Minute)) {
		t.Fatalf("새 위반은 2분 제한이어야 한다: %+v", v)
	}
}

func TestGateServiceSeparation(t *testing.T) {
	blog := func(o *observation) {
		o.service, o.actor = serviceBlog, 0
		o.registeredIP, o.google, o.secondFactor = false, false, false
	}
	for _, blogFirst := range []bool{false, true} {
		b := newGateBench(true)
		attacked, other := normalRequest(1), requestWith(2, blog)
		if blogFirst {
			attacked, other = other, attacked
		}
		attacked.probe = true
		if v := b.check(attacked); v.allowed || v.until.IsZero() {
			t.Fatalf("탐색이 제한되지 않았다: %+v", v)
		}
		if v := b.check(other); !v.allowed {
			t.Fatalf("다른 서비스까지 제한됐다: %+v", v)
		}
	}
}

func TestGateNonProbeNeverRestrictsIP(t *testing.T) {
	cases := map[string]func(*observation){
		"인증 불일치":    func(o *observation) { o.google = false },
		"인증 반복 실패":  func(o *observation) { o.google, o.repeated = false, true },
		"업무 반복 실패":  func(o *observation) { o.repeated = true },
		"예산 초과":     func(o *observation) { o.over = true },
		"절대 한도 초과":  func(o *observation) { o.within = false },
		"출발지 모름 탐색": func(o *observation) { o.ip, o.probe = 0, true },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			b := newGateBench(true)
			for event := uint64(1); event <= 5; event++ {
				if v := b.check(requestWith(event, change)); v.allowed || !v.until.IsZero() {
					t.Fatalf("요청만 거절해야 한다: %+v", v)
				}
			}
			if v := b.check(normalRequest(6)); !v.allowed {
				t.Fatalf("같은 IP의 정상 요청이 막혔다: %+v", v)
			}
		})
	}
}

func TestGateScheduledWork(t *testing.T) {
	batch := requestWith(1, func(o *observation) { o.read, o.over, o.scheduled = false, true, true })
	if v := newGateBench(true).check(batch); !v.allowed || v.limit {
		t.Fatalf("예정된 일괄 작업이 막혔다: %+v", v)
	}
}

func TestGateObserveMode(t *testing.T) {
	b := newGateBench(false)
	probe := requestWith(1, func(o *observation) { o.probe = true })
	if v := b.check(probe); !v.allowed || !v.limit || !v.until.IsZero() {
		t.Fatalf("관찰 모드는 판정만 남겨야 한다: %+v", v)
	}

	b.enforce.Store(true)
	if v := b.check(normalRequest(2)); !v.allowed {
		t.Fatalf("관찰 중 탐색이 장부에 남았다: %+v", v)
	}
	probe.event = 3
	if v := b.check(probe); v.allowed || v.until.IsZero() {
		t.Fatalf("집행 모드에서 제한되지 않았다: %+v", v)
	}

	// 관찰 모드로 돌아가면 이미 만든 제한도 집행하지 않는다.
	b.enforce.Store(false)
	if v := b.check(normalRequest(4)); !v.allowed || v.admit {
		t.Fatalf("관찰 모드에서 기존 제한을 집행했다: %+v", v)
	}
}

func TestGateFailures(t *testing.T) {
	write := func(o *observation) { o.read = false }

	t.Run("장부 조회 장애", func(t *testing.T) {
		b, l := newGateBench(true), &brokenLedger{down: true}
		b.ledger = l
		for _, o := range []observation{
			normalRequest(1),
			requestWith(2, write),
			requestWith(3, func(o *observation) { o.probe = true }),
		} {
			if v := b.check(o); v.allowed || !errors.Is(v.err, errGateLedger) {
				t.Fatalf("장부 장애에 통과했다: %+v", v)
			}
		}
		if l.records != 0 {
			t.Fatalf("장부 장애 중 제한을 %d번 기록했다", l.records)
		}
		b.enforce.Store(false)
		if v := b.check(normalRequest(4)); !v.allowed {
			t.Fatalf("관찰 모드가 장부 장애로 막았다: %+v", v)
		}
	})

	t.Run("장부 기록 장애", func(t *testing.T) {
		b, l := newGateBench(true), &brokenLedger{}
		b.ledger = l
		v := b.check(requestWith(1, func(o *observation) { o.probe = true }))
		if v.allowed || !v.until.IsZero() || !errors.Is(v.err, errGateLedger) || l.records != 1 {
			t.Fatalf("기록 실패를 제한 성공으로 처리했다: %+v", v)
		}
	})

	t.Run("유효 정책 없음", func(t *testing.T) {
		b := newGateBench(true)
		if v := b.check(requestWith(1, func(o *observation) { o.policyValid = false })); !v.allowed {
			t.Fatalf("제한과 한도를 확인한 저위험 조회가 막혔다: %+v", v)
		}
		v := b.check(requestWith(2, func(o *observation) { o.policyValid, o.read = false, false }))
		if v.allowed || !v.retry {
			t.Fatalf("일반 발행은 일시 거절하고 재시도를 안내해야 한다: %+v", v)
		}
	})

	t.Run("시각 이상", func(t *testing.T) {
		b := newGateBench(true)
		v := b.check(requestWith(1, func(o *observation) { o.clockValid, o.probe = false, true }))
		if v.allowed || !v.until.IsZero() {
			t.Fatalf("시각을 믿을 수 없는데 통과하거나 제한을 만들었다: %+v", v)
		}
		if v := b.check(normalRequest(2)); !v.allowed {
			t.Fatalf("시각 복구 뒤 막혔다: %+v", v)
		}
	})

	t.Run("고위험 근거 부족", func(t *testing.T) {
		o := requestWith(1, func(o *observation) { o.read, o.high, o.known = false, true, false })
		if v := newGateBench(true).check(o); v.allowed {
			t.Fatalf("근거가 부족한 고위험 작업을 집행했다: %+v", v)
		}
	})
}

func TestGatePolicyFailure(t *testing.T) {
	cause := errors.New("합성 정책 장애")
	faults := map[string]rule{
		"panic": func(tm.Context, tm.Backing) (float64, any) { panic(cause) },
		"error": func(tm.Context, tm.Backing) (float64, any) { return 1, cause },
	}
	targets := map[string]func(*rules, rule){
		"Admit":  func(r *rules, f rule) { r.admit = f },
		"Limit":  func(r *rules, f rule) { r.limit = f },
		"Review": func(r *rules, f rule) { r.review = f },
		"Retry":  func(r *rules, f rule) { r.retry = f },
	}
	cases := []struct {
		name             string
		change           func(*observation)
		observe, enforce bool
		auth             bool
	}{
		{"저위험 조회", func(o *observation) {}, true, true, true},
		{"검토 대상 조회", func(o *observation) { o.mismatch, o.appeal = true, true }, true, true, true},
		{"일반 발행", func(o *observation) { o.read = false }, true, false, true},
		{"고위험 조회", func(o *observation) { o.high = true }, true, false, true},
		{"탐색", func(o *observation) { o.probe = true }, true, false, true},
		{"예산 초과", func(o *observation) { o.over = true }, true, false, true},
		{"출발지 모름", func(o *observation) { o.ip = 0 }, true, false, true},
		{"절대 한도 초과", func(o *observation) { o.within = false }, false, false, true},
		{"인증 없음", func(o *observation) { o.google = false }, false, false, false},
	}
	for target, inject := range targets {
		for fault, broken := range faults {
			for _, c := range cases {
				t.Run(target+"/"+fault+"/"+c.name, func(t *testing.T) {
					for _, enforce := range []bool{false, true} {
						b, l := newGateBench(enforce), &brokenLedger{}
						b.ledger = l
						inject(&b.rules, broken)
						allowed := c.observe
						if enforce {
							allowed = c.enforce
						}
						want := verdict{allowed: allowed, retry: c.auth && !allowed, err: errPolicy}
						if v := b.check(requestWith(1, c.change)); v != want {
							t.Fatalf("집행=%v: got %+v, want %+v", enforce, v, want)
						}
						if l.records != 0 || len(b.queue.items) != 0 {
							t.Fatalf("집행=%v: 장부 기록 %d건, 검토 %d건을 만들었다", enforce, l.records, len(b.queue.items))
						}
					}
				})
			}
		}
	}

	t.Run("기존 제한 유지", func(t *testing.T) {
		b := newGateBench(true)
		first := b.check(requestWith(1, func(o *observation) { o.probe = true }))
		b.rules.admit = faults["panic"]
		want := verdict{retry: true, until: first.until, err: errPolicy}
		if v := b.check(normalRequest(2)); first.until.IsZero() || v != want {
			t.Fatalf("got %+v, want %+v", v, want)
		}
	})
}

func TestGateReviewQueue(t *testing.T) {
	b := newGateBench(true)
	clock := func() time.Time { return b.now }
	b.queue = newQueue(2, 1, 8, time.Minute, clock)
	mismatch := func(o *observation) { o.mismatch = true }

	if v := b.check(normalRequest(1)); v.review || v.queued {
		t.Fatalf("정상 요청을 검토에 넣었다: %+v", v)
	}
	if v := b.check(requestWith(2, mismatch)); !v.review || !v.queued {
		t.Fatalf("수량 불일치가 대기열에 없다: %+v", v)
	}
	if v := b.check(requestWith(2, mismatch)); v.queued {
		t.Fatalf("같은 사건을 중복해 넣었다: %+v", v)
	}
	if v := b.check(requestWith(3, mismatch)); !v.review || v.queued {
		t.Fatalf("일반 사건이 이의 제기용 여력을 썼다: %+v", v)
	}
	if v := b.check(requestWith(4, func(o *observation) { o.mismatch, o.appeal = true, true })); !v.queued {
		t.Fatalf("이의 제기가 대기열에 없다: %+v", v)
	}
	if v := b.check(normalRequest(5)); !v.allowed {
		t.Fatalf("대기열이 차서 실시간 판정이 막혔다: %+v", v)
	}
	if item, ok := b.queue.take(); !ok || item.event != 4 {
		t.Fatalf("이의 제기를 먼저 꺼내지 않았다: %+v, %v", item, ok)
	}
}

func TestGateAppealWithoutEvidence(t *testing.T) {
	b := newGateBench(true)
	appeal := func(o *observation) { o.appeal = true }
	if v := b.check(requestWith(1, appeal)); !v.allowed || v.queued || len(b.queue.items) != 0 {
		t.Fatalf("근거 없는 이의 제기를 모델 검토에 넣었다: %+v", v)
	}
	// 나중에 근거가 생기면 같은 사건도 받는다.
	if v := b.check(requestWith(1, func(o *observation) { o.mismatch, o.appeal = true, true })); !v.queued {
		t.Fatalf("근거가 생긴 이의 제기가 대기열에 없다: %+v", v)
	}
}

func TestGateReviewRequiresIdentity(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*observation)
	}{
		{"사건 번호 0", func(o *observation) { o.event = 0 }},
		{"가명 0", func(o *observation) { o.ip = 0 }},
		{"인증 없음", func(o *observation) { o.google = false }},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newGateBench(true)
			o := requestWith(1, func(o *observation) { o.mismatch, o.appeal = true, true })
			c.change(&o)
			if v := b.check(o); !v.review || v.queued || len(b.queue.items) != 0 {
				t.Fatalf("hacker에 맡길 수 없는 사건을 넣었다: %+v", v)
			}
		})
	}
}

func TestGateReviewNewEvidence(t *testing.T) {
	b := newGateBench(true)
	repeated := requestWith(1, func(o *observation) { o.known, o.repeated = false, true })
	if v := b.check(repeated); !v.queued {
		t.Fatalf("첫 검토가 대기열에 없다: %+v", v)
	}
	if _, ok := b.queue.take(); !ok {
		t.Fatal("첫 검토를 꺼내지 못했다")
	}
	if v := b.check(repeated); v.queued {
		t.Fatalf("새 근거 없이 다시 검토한다: %+v", v)
	}
	// 근거 수가 같아도 다른 관측이면 새 근거다.
	if v := b.check(requestWith(1, func(o *observation) { o.mismatch = true })); !v.queued {
		t.Fatalf("새 근거가 있는 같은 사건을 받지 않았다: %+v", v)
	}
	item, ok := b.queue.take()
	want := []hacker.Evidence{{ID: 3, Fact: "수량 불일치"}}
	if !ok || item.event != 1 || !reflect.DeepEqual(item.in.Evidence, want) {
		t.Fatalf("다시 검토할 사건 = %+v, %v", item, ok)
	}
}

func TestGateAnalysisInput(t *testing.T) {
	got := requestWith(7, func(o *observation) {
		o.repeated, o.over, o.mismatch, o.probe, o.scheduled = true, true, true, true, true
	}).analysis()
	want := hacker.Input{
		Job: 7, Subject: 101, Question: "정상 업무인가",
		Evidence: []hacker.Evidence{
			{ID: 1, Fact: "반복 실패"},
			{ID: 2, Fact: "예산 초과"},
			{ID: 3, Fact: "수량 불일치"},
			{ID: 4, Fact: "탐색 확정"},
			{ID: 5, Fact: "예정 작업"},
		},
		Rules:   []string{"반복 실패", "예산 초과", "수량 불일치", "탐색 확정"},
		Counter: []uint64{5},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}

	// 일부만 관측돼도 근거 번호는 밀리지 않는다.
	got = requestWith(8, func(o *observation) { o.mismatch, o.scheduled = true, true }).analysis()
	want = hacker.Input{
		Job: 8, Subject: 101, Question: "정상 업무인가",
		Evidence: []hacker.Evidence{{ID: 3, Fact: "수량 불일치"}, {ID: 5, Fact: "예정 작업"}},
		Rules:    []string{"수량 불일치"},
		Counter:  []uint64{5},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}
