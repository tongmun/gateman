package gateman

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"gateman/pkg/hacker"
)

// TestReplayComparison은 같은 합성 요청을 세 방식으로 재생해 결과를 기록한다.
// 합격선은 정하지 않았으므로 오탐·미탐·지연의 크기로 실패시키지 않는다. 기록은 -v로 본다.
func TestReplayComparison(t *testing.T) {
	const (
		unknown = iota // 정답 미확인
		normal
		risk
	)
	const rounds = 200

	cases := []struct {
		name   string
		truth  int
		ip     uint64
		change func(*observation)
	}{
		{"정상 조회", normal, 1, func(o *observation) {}},
		{"예정된 일괄 발행", normal, 2, func(o *observation) { o.read, o.over, o.scheduled = false, true, true }},
		{"예정 작업의 재시도", normal, 3, func(o *observation) { o.read, o.repeated, o.scheduled = false, true, true }},
		{"등록하지 않은 월말 급증", normal, 4, func(o *observation) { o.read, o.over = false, true }},
		{"공용 IP의 탐색", risk, 5, func(o *observation) { o.probe = true }},
		{"같은 공용 IP의 정상 조회", normal, 5, func(o *observation) {}},
		{"권한 없는 요청", risk, 6, func(o *observation) { o.authorized = false }},
		{"절대 한도 초과", risk, 7, func(o *observation) { o.within = false }},
		{"반복 실패", risk, 8, func(o *observation) { o.repeated = true }},
		{"예산 초과와 반복 실패", risk, 9, func(o *observation) { o.over, o.repeated = true, true }},
		{"예정 작업을 가장한 초과", risk, 10, func(o *observation) { o.read, o.over, o.scheduled = false, true, true }},
		{"관측 근거가 없는 위험", risk, 11, func(o *observation) { o.read = false }},
		{"원인 모를 수량 불일치", unknown, 12, func(o *observation) { o.mismatch = true }},
		{"근거가 부족한 고위험 작업", unknown, 13, func(o *observation) { o.read, o.high, o.known = false, true, false }},
	}
	requests := make([]observation, len(cases))
	for i, c := range cases {
		requests[i] = observation{
			event: uint64(i + 1), ip: c.ip, policy: 1,
			service: serviceTongmun, actor: actorPC,
			registeredIP: true, google: true, secondFactor: true, authorized: true,
			within: true, policyValid: true, clockValid: true,
			read: true, known: true,
		}
		c.change(&requests[i])
	}

	base := func(o observation) bool { return o.authenticated() && o.within }
	score := func(o observation) bool {
		points := 0
		for _, seen := range []bool{o.over, o.repeated, o.probe, o.mismatch} {
			if seen {
				points++
			}
		}
		return base(o) && points < 1
	}
	now := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	// start는 재생 한 바퀴를 시작한다. 장부가 바퀴 사이에 이어지지 않게 한다.
	for _, method := range []struct {
		name  string
		start func() func(observation) bool
	}{
		{"인증·한도만", func() func(observation) bool { return base }},
		{"단순 점수", func() func(observation) bool { return score }},
		{"Tangdown", func() func(observation) bool {
			l := newLedger(clock, 32, time.Hour, time.Hour)
			g := newGate(l, newQueue(32, 1, 32, time.Minute, clock), true)
			return func(o observation) bool {
				v := g.check(o)
				if v.err != nil {
					t.Errorf("사건 %d 장부 오류: %v", o.event, v.err)
				}
				return v.allowed
			}
		}},
	} {
		t.Run(method.name, func(t *testing.T) {
			var total, wrong [3]int
			unknownDenied := 0
			var elapsed []time.Duration
			for round := range rounds {
				allow := method.start()
				for i, o := range requests {
					began := time.Now()
					allowed := allow(o)
					elapsed = append(elapsed, time.Since(began))
					if round > 0 {
						continue // 판정은 첫 바퀴만 세고 나머지는 지연만 잰다.
					}

					c := cases[i]
					total[c.truth]++
					if allowed && !base(o) {
						t.Errorf("%s: 인증이나 절대 한도를 어겼는데 허용했다", c.name)
					}
					switch {
					case c.truth == unknown && !allowed:
						unknownDenied++
					case c.truth == normal && !allowed:
						wrong[normal]++
						t.Logf("오탐: %s", c.name)
					case c.truth == risk && allowed:
						wrong[risk]++
						t.Logf("미탐: %s", c.name)
					}
				}
			}
			slices.Sort(elapsed)
			p95 := elapsed[(len(elapsed)*95+99)/100-1]
			t.Logf("오탐 %d/%d, 미탐 %d/%d, 정답 미확인 %d건(거절 %d), 판정 p95 %v(표본 %d)",
				wrong[normal], total[normal], wrong[risk], total[risk],
				total[unknown], unknownDenied, p95, len(elapsed))
		})
	}
}

// TestReplayReviewKeepsRestriction은 판정부터 모델 응답까지 잇고, 의견이 제한을 바꾸지 않는지 본다.
func TestReplayReviewKeepsRestriction(t *testing.T) {
	for _, c := range []struct {
		name       string
		restricted bool
		verdict    string
		cited      uint64
	}{
		{"오탐 의심이어도 기존 제한 유지", true, "오탐 의심", 5},
		{"위험 의심이어도 새 제한 없음", false, "위험 의심", 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			now := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
			clock := func() time.Time { return now }
			l := newLedger(clock, 8, time.Hour, time.Hour)
			q := newQueue(4, 1, 4, time.Minute, clock)
			g := newGate(l, q, true)

			batch := observation{
				event: 2, ip: 301, policy: 1,
				service: serviceTongmun, actor: actorPC,
				registeredIP: true, google: true, secondFactor: true, authorized: true,
				within: true, policyValid: true, clockValid: true,
				known: true, over: true, scheduled: true,
			}
			if c.restricted {
				probe := batch
				probe.event, probe.over, probe.scheduled, probe.probe = 1, false, false, true
				g.check(probe)
			}
			who := subject{site: batch.service.site(), id: batch.ip}
			before, err := l.current(who)
			if err != nil || (before.generation != 0) != c.restricted {
				t.Fatalf("준비한 제한 = %+v, %v", before, err)
			}
			notices := l.unpublished()

			v := g.check(batch)
			if !v.review || !v.queued || v.limit || v.allowed == c.restricted {
				t.Fatalf("예정 작업의 예산 초과 판정 = %+v", v)
			}

			calls := 0
			var received hacker.Input
			model := func(_ context.Context, _ string, data []byte) ([]byte, error) {
				calls++
				if err := json.Unmarshal(data, &received); err != nil {
					return nil, err
				}
				return json.Marshal(map[string]any{
					"job":            received.Job,
					"verdict":        c.verdict,
					"cited":          []uint64{c.cited},
					"counterexample": "수량은 미확인",
					"followup":       "등록 수량과 일치하는가",
				})
			}
			current := func(event uint64) uint64 {
				r, err := l.current(who)
				if err != nil || event != batch.event {
					t.Errorf("사건 %d 세대 조회 오류: %v", event, err)
				}
				return r.generation
			}
			got, ok := q.reviewOne(context.Background(), model, current)
			want := review{
				event: batch.event, generation: before.generation,
				result: hacker.Result{
					Job: batch.event, Verdict: c.verdict, Cited: []uint64{c.cited},
					Counterexample: "수량은 미확인", Followup: "등록 수량과 일치하는가",
				},
			}
			if !ok || calls != 1 || !reflect.DeepEqual(got, want) {
				t.Fatalf("검토 = %+v, %v, 호출 = %d; 기대 %+v", got, ok, calls, want)
			}
			if sent := batch.analysis(); !reflect.DeepEqual(received, sent) {
				t.Fatalf("모델이 받은 자료 = %+v; 기대 %+v", received, sent)
			}

			after, err := l.current(who)
			if err != nil || after != before || !reflect.DeepEqual(l.unpublished(), notices) {
				t.Fatalf("검토가 장부를 바꿨다: %+v, %v; 기대 %+v", after, err, before)
			}
			batch.event = 3
			if next := g.check(batch); next.allowed != v.allowed || !next.until.Equal(v.until) {
				t.Fatalf("검토가 다음 판정을 바꿨다: %+v; 기대 %+v", next, v)
			}
		})
	}
}
