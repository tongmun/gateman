package gateman

import (
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"gateman/internal/tangdown/cli/services/policy"
	"gateman/pkg/hacker"

	tm "github.com/tangine/tangine/go/pkg/tangine"
)

// service는 제한 이력을 나누는 단위다. 영값은 모름이다.
type service uint8

const (
	serviceTongmun service = iota + 1
	serviceBlog
)

func (s service) site() string {
	switch s {
	case serviceTongmun:
		return "tongmun"
	case serviceBlog:
		return "blog"
	}
	return ""
}

// actor는 통문 접속 주체의 종류다. 영값은 모름이다.
type actor uint8

const (
	actorPC actor = iota + 1
	actorDesk
	actorPhone
)

// observation은 요청 한 건의 관측이다. 가명 숫자와 불리언, 고정된 계약 진단만 담는다.
type observation struct {
	event   uint64
	ip      uint64 // 가명 IP. 0은 출발지 모름
	policy  uint64 // 적용한 정책 버전
	service service
	actor   actor

	// 통문이 검증한 접속 조건
	registeredIP bool
	google       bool
	secondFactor bool
	mutualTLS    bool
	device       bool
	mobileRoute  bool // 휴대폰 전용 인증 경로
	authorized   bool // 요청한 작업의 권한

	within      bool
	policyValid bool
	clockValid  bool

	read      bool
	known     bool
	high      bool
	over      bool
	repeated  bool
	scheduled bool
	probe     bool
	mismatch  bool
	appeal    bool

	contractIssue contractIssue // 영값은 계약 일치 또는 계약 검사 없음
}

// violated는 명세를 명확히 어겼는지 알린다. 미지원·모호·추가 입력은 관찰만 한다.
func (i contractIssue) violated() bool {
	switch i {
	case contractRoute, contractMethod, contractPath, contractQuery,
		contractHeader, contractBody, contractMedia:
		return true
	}
	return false
}

// authenticated는 서비스와 접속 주체별 인증·인가·경로 조건을 모두 확인한다.
func (o observation) authenticated() bool {
	if !o.authorized {
		return false
	}
	if o.service == serviceBlog {
		return o.read
	}
	if o.service != serviceTongmun {
		return false
	}
	switch o.actor {
	case actorPC:
		return !o.mobileRoute && o.registeredIP && o.google && o.secondFactor
	case actorDesk:
		return !o.mobileRoute && o.registeredIP && o.mutualTLS
	case actorPhone:
		return o.mobileRoute && o.google && o.secondFactor && o.device
	}
	return false
}

// verdict에서 allowed는 실제 집행 결과이고 admit, limit, review, anomaly는 정책의 판정이다.
type verdict struct {
	allowed bool
	admit   bool
	limit   bool
	review  bool
	retry   bool
	anomaly bool
	queued  bool
	issue   contractIssue // 관측한 계약 진단. 정책 판정이 실패해도 남긴다.
	until   time.Time     // 집행 중인 IP 제한의 만료 시각
	err     error         // 장부 오류 또는 errPolicy
}

// errPolicy는 정책 판정 실패를 알린다. 원래 오류의 내용은 담지 않는다.
var errPolicy = errors.New("정책 판정 실패")

type rule func(tm.Context, tm.Backing) (float64, any)

type rules struct {
	admit, limit, review, retry, anomaly rule
}

type judgment struct {
	admit, limit, review, retry, anomaly bool
}

// judge는 다섯 사안을 판정한다. 하나라도 panic하거나 error를 돌려주면 모든 판정을 버린다.
func (r rules) judge(ctx tm.Context) (j judgment, err error) {
	defer func() {
		if recover() != nil {
			j, err = judgment{}, errPolicy
		}
	}()
	for _, c := range []struct {
		check rule
		out   *bool
	}{
		{r.admit, &j.admit},
		{r.limit, &j.limit},
		{r.review, &j.review},
		{r.retry, &j.retry},
		{r.anomaly, &j.anomaly},
	} {
		score, detail := c.check(ctx, nil)
		if _, failed := detail.(error); failed {
			return judgment{}, errPolicy
		}
		*c.out = score > 0
	}
	return j, nil
}

// restrictions는 *ledger가 구현한다.
type restrictions interface {
	current(subject) (restriction, error)
	record(s subject, event, policy uint64, confirmed bool) (restriction, error)
}

type gate struct {
	ledger  restrictions
	queue   *queue
	rules   rules
	enforce atomic.Bool // 영값은 관찰 모드
}

func newGate(l restrictions, q *queue, enforce bool) *gate {
	g := &gate{ledger: l, queue: q, rules: rules{
		admit:   policy.CheckingAdmit,
		limit:   policy.CheckingLimit,
		review:  policy.CheckingReview,
		retry:   policy.CheckingRetry,
		anomaly: policy.CheckingAnomaly,
	}}
	g.enforce.Store(enforce)
	return g
}

// checkHTTP는 요청을 계약과 대조한 결과를 관측에 더해 판정한다.
// 계약이 없으면 미지원으로 관찰한다. 컴파일 오류 진단은 호출자가 받는다.
func (g *gate) checkHTTP(o observation, c *contract, r *http.Request, body []byte) verdict {
	o.contractIssue = contractUnsupported
	if c != nil {
		o.contractIssue = c.inspect(r, body)
	}
	return g.check(o)
}

// check는 요청 한 건을 판정하고, 확정된 탐색을 장부에, 검토할 사건을 대기열에 넣는다.
func (g *gate) check(o observation) verdict {
	enforce := g.enforce.Load()
	auth := o.authenticated()
	who := subject{site: o.service.site(), id: o.ip}
	identified := who.site != "" && who.id != 0

	v := verdict{issue: o.contractIssue}
	var active restriction
	if identified {
		active, v.err = g.ledger.current(who)
	}
	// 출발지, 장부, 시각 중 하나라도 모르면 제한이 없다고 확인할 수 없다.
	clear := identified && v.err == nil && o.clockValid && active.until.IsZero()
	healthy := v.err == nil && o.policyValid && o.policy != 0 && o.clockValid
	abnormal := o.over || o.repeated
	unplanned := abnormal && !o.scheduled
	// 계약 위반은 해당 요청만 거절한다. threat와 reviewable에는 넣지 않아 IP 제한과 hacker 검토를 만들지 않는다.
	violated := o.contractIssue.violated()
	safeRead := o.read && !o.high && clear && !o.probe && !unplanned && !violated

	ctx := tm.NewContext()
	ctx.Set("request", map[string]any{
		"auth":              auth,
		"within":            o.within,
		"clear":             clear,
		"healthy":           healthy,
		"probe":             o.probe,
		"unplanned":         unplanned,
		"threat":            o.probe || unplanned,
		"unhealthyWrite":    !healthy && (!o.read || o.high),
		"unknownHigh":       !o.known && o.high,
		"safeRead":          safeRead,
		"reviewable":        !o.known || o.mismatch || (abnormal && o.scheduled),
		"contractViolation": violated,
		"contractAnomaly":   o.contractIssue != contractOK,
	})
	j, err := g.rules.judge(ctx)
	if err != nil {
		// 정책 장애 기준만 적용하고 장부와 검토 대기열에는 아무것도 만들지 않는다.
		v.err = err
		v.allowed = auth && o.within
		if enforce {
			v.allowed = v.allowed && safeRead
			v.until = active.until
		}
		v.retry = auth && !v.allowed
		return v
	}
	v.admit, v.limit, v.review, v.anomaly = j.admit, j.limit, j.review, j.anomaly

	// IP 제한은 확정된 탐색에만 적용한다. 나머지 제한은 해당 요청 거절로 끝난다.
	// 사건 번호 0은 무효이므로 장부에 남기지 않는다.
	// 제한 중 들어온 탐색은 만료 뒤 재전달돼도 재위반으로 세지 않도록 사건만 기억시킨다.
	// 이때 v.limit은 거짓이므로 조회와 기록 사이에 제한이 만료돼도 새 제한을 만들지 않는다.
	if enforce && identified && healthy && o.event != 0 && o.probe && (v.limit || !active.until.IsZero()) {
		var next restriction
		if next, v.err = g.ledger.record(who, o.event, o.policy, v.limit); v.err == nil {
			active = next
		}
	}

	// 인증·인가와 절대 한도는 정책 판정이나 관찰 모드로 상쇄하지 못한다.
	v.allowed = auth && o.within
	if enforce {
		v.allowed = v.allowed && clear && v.admit && !v.limit
		v.until = active.until
	}
	v.retry = !v.allowed && j.retry

	// 인증되지 않았거나 사건 번호·가명이 없는 요청은 hacker에 맡기지 않는다.
	if (v.review || o.appeal) && auth && o.event != 0 && o.ip != 0 {
		// 근거가 없는 사건은 hacker가 분석할 수 없으므로 대기열에 넣지 않는다.
		if in := o.analysis(); len(in.Evidence) > 0 {
			limited := enforce && (v.limit || !active.until.IsZero())
			v.queued = g.queue.enqueue(o.event, active.generation, o.appeal, limited, in)
		}
	}
	return v
}

// analysis는 관측을 허용된 문구와 가명 숫자만으로 hacker 입력으로 옮긴다.
// 대기열이 근거 번호로 새 근거를 가리므로 번호는 관측 항목마다 고정한다.
func (o observation) analysis() hacker.Input {
	in := hacker.Input{Job: o.event, Subject: o.ip, Question: "정상 업무인가"}
	for _, f := range []struct {
		id            uint64
		seen, counter bool
		fact          string
	}{
		{1, o.repeated, false, "반복 실패"},
		{2, o.over, false, "예산 초과"},
		{3, o.mismatch, false, "수량 불일치"},
		{4, o.probe, false, "탐색 확정"},
		{5, o.scheduled, true, "예정 작업"},
	} {
		if !f.seen {
			continue
		}
		in.Evidence = append(in.Evidence, hacker.Evidence{ID: f.id, Fact: f.fact})
		if f.counter {
			in.Counter = append(in.Counter, f.id)
		} else {
			in.Rules = append(in.Rules, f.fact)
		}
	}
	return in
}
