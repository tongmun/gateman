package gateman

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"gateman/pkg/hacker"
)

var (
	errReviewStale    = errors.New("현재 세대가 아닌 검토")
	errReviewResponse = errors.New("검토 응답 오류")
)

// review는 검토 의견이다. 제한을 바꿀 권한이 없으며, err가 있으면 result는 비어 있다.
type review struct {
	event, generation uint64
	result            hacker.Result
	err               error
}

type reviewItem struct {
	event, generation uint64
	appeal, limited   bool
	in                hacker.Input
	due               time.Time
}

func (i reviewItem) sample() bool { return !i.appeal && !i.limited }

// reviewRecord는 대기 중이거나 이미 꺼낸 사건의 세대와 근거 번호다.
type reviewRecord struct {
	generation uint64
	evidence   map[uint64]bool
}

func (r *reviewRecord) add(evidence []hacker.Evidence) {
	for _, e := range evidence {
		r.evidence[e.ID] = true
	}
}

// queue는 검토 대기열이다. 용량과 호출 예산에서 각각 reserve만큼은 이의 제기만 쓴다.
type queue struct {
	mu                        sync.Mutex
	capacity, reserve, budget int
	deadline                  time.Duration
	clock                     func() time.Time
	items                     []reviewItem
	records                   map[uint64]*reviewRecord
}

func newQueue(capacity, reserve, budget int, deadline time.Duration, clock func() time.Time) *queue {
	return &queue{
		capacity: capacity,
		reserve:  max(reserve, 0),
		budget:   budget,
		deadline: deadline,
		clock:    clock,
		records:  make(map[uint64]*reviewRecord),
	}
}

// enqueue는 모델을 호출하지 않고 접수 여부만 돌려준다.
// 같은 세대의 사건은 새 근거가 있거나 대기 중 우선순위가 오를 때만 받는다.
func (q *queue) enqueue(event, generation uint64, appeal, limited bool, in hacker.Input) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.clock()
	q.expire(now)

	rec := q.records[event]
	if rec != nil && generation < rec.generation {
		return false
	}
	same := rec != nil && generation == rec.generation
	fresh := !same || slices.ContainsFunc(in.Evidence, func(e hacker.Evidence) bool {
		return !rec.evidence[e.ID]
	})
	at := q.find(event)
	if same && at >= 0 {
		return q.merge(&q.items[at], rec, appeal, limited, fresh, in)
	}
	if !fresh {
		return false
	}
	if at >= 0 {
		q.remove(at)
	}
	if !q.makeRoom(appeal, limited) {
		return false
	}
	if !same {
		rec = &reviewRecord{generation: generation, evidence: make(map[uint64]bool)}
		q.records[event] = rec
	}
	rec.add(in.Evidence)
	q.items = append(q.items, reviewItem{
		event: event, generation: generation, appeal: appeal, limited: limited,
		in: cloneInput(in), due: now.Add(q.deadline),
	})
	return true
}

// merge는 대기 중인 같은 사건에 합친다. 기한은 늘리지 않는다.
func (q *queue) merge(item *reviewItem, rec *reviewRecord, appeal, limited, fresh bool, in hacker.Input) bool {
	raised := appeal && !item.appeal || limited && !item.limited
	item.appeal = item.appeal || appeal
	item.limited = item.limited || limited
	if fresh {
		item.in = cloneInput(in)
		rec.add(in.Evidence)
	}
	return fresh || raised
}

// makeRoom은 자리를 확인한다. 이의 제기와 제한 사건은 가장 늦은 일반 표본을 밀어낸다.
func (q *queue) makeRoom(appeal, limited bool) bool {
	normal := 0
	for _, item := range q.items {
		if !item.appeal {
			normal++
		}
	}
	if len(q.items) < q.capacity && (appeal || normal < q.capacity-q.reserve) {
		return true
	}
	if !appeal && !limited {
		return false
	}
	for at := len(q.items) - 1; at >= 0; at-- {
		if q.items[at].sample() {
			q.remove(at)
			return true
		}
	}
	return false
}

func (q *queue) find(event uint64) int {
	return slices.IndexFunc(q.items, func(i reviewItem) bool { return i.event == event })
}

func (q *queue) remove(at int) {
	delete(q.records, q.items[at].event)
	q.items = slices.Delete(q.items, at, at+1)
}

func (q *queue) expire(now time.Time) {
	for at := len(q.items) - 1; at >= 0; at-- {
		if !now.Before(q.items[at].due) {
			q.remove(at)
		}
	}
}

// take는 이의 제기, 제한 사건, 일반 표본 순으로 한 건을 꺼내고 예산 하나를 쓴다.
func (q *queue) take() (reviewItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.expire(q.clock())
	at := slices.IndexFunc(q.items, func(i reviewItem) bool { return i.appeal })
	if at < 0 && q.budget > q.reserve {
		at = slices.IndexFunc(q.items, func(i reviewItem) bool { return i.limited })
		if at < 0 && len(q.items) > 0 {
			at = 0
		}
	}
	if at < 0 || q.budget <= 0 {
		return reviewItem{}, false
	}
	item := q.items[at]
	q.items = slices.Delete(q.items, at, at+1)
	q.budget--
	return item, true
}

// refund는 모델을 부르지 않은 건의 예산과 기록을 되돌린다.
func (q *queue) refund(item reviewItem) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.budget++
	rec := q.records[item.event]
	if rec != nil && rec.generation == item.generation && q.find(item.event) < 0 {
		delete(q.records, item.event)
	}
}

func (q *queue) superseded(item reviewItem) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	rec := q.records[item.event]
	return rec != nil && rec.generation != item.generation
}

// reviewOne은 별도 워커가 부른다. 한 건을 꺼내 모델을 많아야 한 번 호출하고 재시도하지 않는다.
// current는 제한 장부의 현재 세대를 돌려준다. 꺼낼 건이 없으면 false다.
func (q *queue) reviewOne(ctx context.Context, m hacker.Model, current func(event uint64) uint64) (review, bool) {
	item, ok := q.take()
	if !ok {
		return review{}, false
	}
	out := review{event: item.event, generation: item.generation}
	if current(item.event) != item.generation {
		q.refund(item)
		out.err = errReviewStale
		return out, true
	}

	ctx, cancel := context.WithTimeout(ctx, item.due.Sub(q.clock()))
	defer cancel()
	result, err := hacker.Analyze(ctx, m, item.in)

	if q.superseded(item) || current(item.event) != item.generation {
		out.err = errReviewStale
		return out, true
	}
	if err != nil {
		out.err = fmt.Errorf("검토 분석 실패: %w", err)
		return out, true
	}
	if ctx.Err() != nil || !q.clock().Before(item.due) {
		out.err = context.DeadlineExceeded
		return out, true
	}
	if out.err = checkReview(item.in, result); out.err == nil {
		out.result = result
	}
	return out, true
}

// checkReview는 작업 번호, 판정값, 인용한 근거가 해당 사건에 속하는지 대조한다.
func checkReview(in hacker.Input, r hacker.Result) error {
	if r.Job != in.Job {
		return fmt.Errorf("%w: 작업 번호 불일치", errReviewResponse)
	}
	switch r.Verdict {
	case "오탐 의심", "위험 의심":
		if len(r.Cited) == 0 {
			return fmt.Errorf("%w: 인용 근거 없음", errReviewResponse)
		}
	case "근거 부족":
	default:
		return fmt.Errorf("%w: 알 수 없는 판정", errReviewResponse)
	}
	for _, id := range r.Cited {
		if !slices.ContainsFunc(in.Evidence, func(e hacker.Evidence) bool { return e.ID == id }) {
			return fmt.Errorf("%w: 사건에 없는 근거 %d", errReviewResponse, id)
		}
	}
	return nil
}

func cloneInput(in hacker.Input) hacker.Input {
	in.Evidence = slices.Clone(in.Evidence)
	in.Rules = slices.Clone(in.Rules)
	in.Counter = slices.Clone(in.Counter)
	return in
}
