package gateman

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"gateman/pkg/hacker"
)

type reviewClock struct{ now time.Time }

func (c *reviewClock) read() time.Time { return c.now }

func newReviewClock() *reviewClock {
	return &reviewClock{now: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)}
}

func reviewInput(job uint64) hacker.Input {
	return hacker.Input{
		Job: job, Subject: 7, Question: "정상 업무인가",
		Evidence: []hacker.Evidence{{ID: 1, Fact: "반복 실패"}, {ID: 2, Fact: "예정 작업"}},
		Rules:    []string{"반복 실패"},
		Counter:  []uint64{2},
	}
}

func reviewResult(job uint64) hacker.Result {
	return hacker.Result{
		Job: job, Verdict: "오탐 의심", Cited: []uint64{2},
		Counterexample: "예정 작업", Followup: "정상 업무인가",
	}
}

func reviewModel(calls *int, r hacker.Result) hacker.Model {
	return func(context.Context, string, []byte) ([]byte, error) {
		*calls++
		return json.Marshal(map[string]any{
			"job": r.Job, "verdict": r.Verdict, "cited": r.Cited,
			"counterexample": r.Counterexample, "followup": r.Followup,
		})
	}
}

func generationOne(uint64) uint64 { return 1 }

func mustEnqueue(t *testing.T, want, got bool) {
	t.Helper()
	if got != want {
		t.Fatalf("enqueue = %v, 기대 %v", got, want)
	}
}

func TestReviewOneSuccess(t *testing.T) {
	q := newQueue(4, 1, 4, time.Minute, newReviewClock().read)
	mustEnqueue(t, true, q.enqueue(1, 1, false, true, reviewInput(1)))
	calls := 0
	m := reviewModel(&calls, reviewResult(1))
	got, ok := q.reviewOne(context.Background(), m, generationOne)
	if !ok || got.err != nil || got.event != 1 || got.result.Verdict != "오탐 의심" {
		t.Fatalf("검토 = %+v, %v", got, ok)
	}
	if _, ok := q.reviewOne(context.Background(), m, generationOne); ok || calls != 1 {
		t.Fatalf("빈 대기열에서 꺼냄 = %v, 호출 = %d", ok, calls)
	}
}

func TestReviewCapacityReserve(t *testing.T) {
	q := newQueue(3, 1, 9, time.Minute, newReviewClock().read)
	mustEnqueue(t, true, q.enqueue(1, 1, false, false, reviewInput(1)))
	mustEnqueue(t, true, q.enqueue(2, 1, false, true, reviewInput(2)))
	mustEnqueue(t, false, q.enqueue(3, 1, false, false, reviewInput(3)))
	mustEnqueue(t, true, q.enqueue(4, 1, true, true, reviewInput(4)))
	// 제한 사건은 일반 표본 1을 밀어내고, 표본이 더 없으면 거절된다.
	mustEnqueue(t, true, q.enqueue(5, 1, false, true, reviewInput(5)))
	mustEnqueue(t, false, q.enqueue(6, 1, true, true, reviewInput(6)))
	for _, want := range []uint64{4, 2, 5} {
		if item, ok := q.take(); !ok || item.event != want {
			t.Fatalf("꺼낸 사건 = %d, %v, 기대 %d", item.event, ok, want)
		}
	}
}

func TestReviewBudgetReserve(t *testing.T) {
	q := newQueue(4, 1, 2, time.Minute, newReviewClock().read)
	mustEnqueue(t, true, q.enqueue(1, 1, false, true, reviewInput(1)))
	mustEnqueue(t, true, q.enqueue(2, 1, false, true, reviewInput(2)))
	if _, ok := q.take(); !ok {
		t.Fatal("첫 건을 꺼내지 못함")
	}
	if _, ok := q.take(); ok {
		t.Fatal("이의 제기용 예산을 일반 건이 씀")
	}
	// 대기 중인 사건도 이의 제기가 들어오면 남겨 둔 예산을 쓴다.
	mustEnqueue(t, true, q.enqueue(2, 1, true, true, reviewInput(2)))
	if item, ok := q.take(); !ok || item.event != 2 {
		t.Fatal("이의 제기를 꺼내지 못함")
	}
	mustEnqueue(t, true, q.enqueue(3, 1, true, true, reviewInput(3)))
	if _, ok := q.take(); ok {
		t.Fatal("예산을 넘겨 꺼냄")
	}
}

func TestReviewDuplicateAndGeneration(t *testing.T) {
	q := newQueue(4, 1, 9, time.Minute, newReviewClock().read)
	mustEnqueue(t, true, q.enqueue(1, 2, false, true, reviewInput(1)))
	mustEnqueue(t, false, q.enqueue(1, 2, false, true, reviewInput(1)))
	mustEnqueue(t, false, q.enqueue(1, 1, true, true, reviewInput(1)))
	mustEnqueue(t, true, q.enqueue(1, 3, false, true, reviewInput(2)))
	if item, ok := q.take(); !ok || item.generation != 3 {
		t.Fatalf("세대 = %d, %v", item.generation, ok)
	}
	if _, ok := q.take(); ok {
		t.Fatal("이전 세대가 남음")
	}
	mustEnqueue(t, false, q.enqueue(1, 3, false, true, reviewInput(3)))
	in := reviewInput(3)
	in.Evidence = append(in.Evidence, hacker.Evidence{ID: 3, Fact: "수량 불일치"})
	mustEnqueue(t, true, q.enqueue(1, 3, false, true, in))
}

func TestReviewDeadline(t *testing.T) {
	c := newReviewClock()
	q := newQueue(4, 1, 9, time.Minute, c.read)
	mustEnqueue(t, true, q.enqueue(1, 1, false, true, reviewInput(1)))
	c.now = c.now.Add(time.Minute)
	if _, ok := q.take(); ok {
		t.Fatal("기한이 지난 건을 꺼냄")
	}

	mustEnqueue(t, true, q.enqueue(2, 1, false, true, reviewInput(2)))
	calls := 0
	m := reviewModel(&calls, reviewResult(2))
	late := func(ctx context.Context, s string, b []byte) ([]byte, error) {
		c.now = c.now.Add(time.Minute)
		return m(ctx, s, b)
	}
	got, ok := q.reviewOne(context.Background(), late, generationOne)
	if !ok || !errors.Is(got.err, context.DeadlineExceeded) || got.result.Verdict != "" {
		t.Fatalf("늦은 결과 = %+v, %v", got, ok)
	}
}

func TestReviewStaleGeneration(t *testing.T) {
	q := newQueue(4, 0, 1, time.Minute, newReviewClock().read)
	calls := 0
	m := reviewModel(&calls, reviewResult(1))

	mustEnqueue(t, true, q.enqueue(1, 1, false, true, reviewInput(1)))
	got, _ := q.reviewOne(context.Background(), m, func(uint64) uint64 { return 2 })
	if !errors.Is(got.err, errReviewStale) || calls != 0 || q.budget != 1 {
		t.Fatalf("호출 전 구세대 = %+v, 호출 = %d, 예산 = %d", got, calls, q.budget)
	}

	mustEnqueue(t, true, q.enqueue(1, 1, false, true, reviewInput(1)))
	generation := uint64(1)
	changing := func(ctx context.Context, s string, b []byte) ([]byte, error) {
		generation = 2
		return m(ctx, s, b)
	}
	got, _ = q.reviewOne(context.Background(), changing, func(uint64) uint64 { return generation })
	if !errors.Is(got.err, errReviewStale) || calls != 1 || got.result.Verdict != "" {
		t.Fatalf("호출 뒤 구세대 = %+v, 호출 = %d", got, calls)
	}
}

func TestReviewFailureIsNotRetried(t *testing.T) {
	q := newQueue(4, 0, 9, time.Minute, newReviewClock().read)
	mustEnqueue(t, true, q.enqueue(1, 1, false, true, reviewInput(1)))
	calls := 0
	failed := errors.New("합성 오류")
	m := func(context.Context, string, []byte) ([]byte, error) {
		calls++
		return nil, failed
	}
	got, ok := q.reviewOne(context.Background(), m, generationOne)
	if !ok || got.err == nil || got.result.Verdict != "" || calls != 1 {
		t.Fatalf("실패 = %+v, %v, 호출 = %d", got, ok, calls)
	}
	if _, ok := q.reviewOne(context.Background(), m, generationOne); ok || calls != 1 {
		t.Fatal("실패한 건을 다시 호출함")
	}
}

func TestReviewEnqueueDuringCall(t *testing.T) {
	q := newQueue(4, 1, 9, 10*time.Second, newReviewClock().read)
	mustEnqueue(t, true, q.enqueue(1, 1, false, true, reviewInput(1)))
	started, release := make(chan struct{}), make(chan struct{})
	calls := 0
	m := reviewModel(&calls, reviewResult(1))
	slow := func(ctx context.Context, s string, b []byte) ([]byte, error) {
		close(started)
		<-release
		return m(ctx, s, b)
	}
	done := make(chan review, 1)
	go func() {
		got, _ := q.reviewOne(context.Background(), slow, generationOne)
		done <- got
	}()
	<-started
	accepted := make(chan bool, 1)
	go func() { accepted <- q.enqueue(2, 1, false, true, reviewInput(2)) }()
	select {
	case ok := <-accepted:
		mustEnqueue(t, true, ok)
	case <-time.After(5 * time.Second):
		t.Fatal("enqueue가 모델 응답을 기다림")
	}
	close(release)
	if got := <-done; got.err != nil {
		t.Fatal(got.err)
	}
}

func TestCheckReview(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*hacker.Result)
		valid  bool
	}{
		{"정상", func(*hacker.Result) {}, true},
		{"근거 부족", func(r *hacker.Result) { r.Verdict, r.Cited = "근거 부족", nil }, true},
		{"작업 번호", func(r *hacker.Result) { r.Job = 9 }, false},
		{"판정값", func(r *hacker.Result) { r.Verdict = "해제" }, false},
		{"인용 없음", func(r *hacker.Result) { r.Cited = nil }, false},
		{"근거 출처", func(r *hacker.Result) { r.Cited = []uint64{2, 99} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := reviewResult(1)
			tc.change(&r)
			err := checkReview(reviewInput(1), r)
			if (err == nil) != tc.valid || err != nil && !errors.Is(err, errReviewResponse) {
				t.Fatalf("오류 = %v, 정상 기대 = %v", err, tc.valid)
			}
		})
	}
}
