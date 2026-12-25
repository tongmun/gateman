package gateman

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"gateman/internal/tangdown/cli/services/policy"

	tm "github.com/tangine/tangine/go/pkg/tangine"
)

// entryObserver는 진입점 하나에서 넘긴 요청의 계약 진단을 센다. 횟수만 남기고 요청 내용은 보관하지 않는다.
// 인증·권한은 보지 않는다. observe는 본문도 보지 않으므로 그 contractOK는 요청 전체가 계약에 맞는다는 뜻이 아니다.
type entryObserver struct {
	contract     *contract // nil이면 계약 없는 서비스
	registration *webRegistration
	anomaly      rule
	guard        *ipGuard // 요청을 받기 전에만 정한다. nil이면 IP 방어를 하지 않는다.

	mu        sync.Mutex
	observed  uint64 // 진단에 실패한 요청까지 포함한 관찰 수
	issues    map[contractIssue]uint64
	anomalies uint64 // 정책이 계약 이상으로 판정한 수
	failures  uint64 // 계약 진단이나 정책 판정에 실패한 수
	injection injectionTotals
	denials   denialTotals
}

// denialReasons는 계약 집행 거절을 나누어 세는 고정 범주다. 출력 순서도 이 순서를 따른다.
var denialReasons = [...]contractIssue{
	contractRoute, contractMethod, contractPath, contractQuery, contractHeader,
	contractBody, contractMedia, contractAmbiguous, contractExtra, contractUnsupported,
}

// denialTotals는 denialReasons 순서의 거절 누계다. 마지막 칸은 고정 범주에 없는 값이다.
type denialTotals [len(denialReasons) + 1]uint64

// injectionTotals는 전달 전 입력 검사의 누계다. 전달을 시도한 요청만 세는 observed와 따로 센다.
type injectionTotals struct {
	inspected uint64 // 결과와 관계없이 검사를 마친 수
	checked   uint64
	skipped   uint64
	failed    uint64
	xss       uint64
	sqli      uint64
	html      uint64
	blocked   uint64 // 탐지, 입력 오류, 내부 오류로 전달하지 않은 수
}

func newEntryObserver(c *contract) *entryObserver {
	return &entryObserver{contract: c, anomaly: policy.CheckingAnomaly, issues: map[contractIssue]uint64{}}
}

// observe는 reverseProxy가 정리한 요청 메타를 받는다. 본문은 읽지 않으며 요청 전달에 영향을 주지 않는다.
// 진단 중 panic은 내용을 남기지 않고 실패로만 센다.
func (e *entryObserver) observe(r *http.Request) {
	// 먼저 등록해 아래 잠금이 풀린 뒤에 실행되게 한다.
	defer func() {
		if recover() != nil {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.observed++
			e.failures++
		}
	}()
	e.recordForwarded(entryIssue(e.contract, r))
}

// observeEnforced는 enforceContract가 원본 요청을 contractOK로 판정한 뒤에만 넘기는 통문 경로의 observe다.
// 관측 메타에는 인증정보 파라미터가 빠져 있어 다시 진단하지 않고, 이미 확인한 결과를 센다.
func (e *entryObserver) observeEnforced(*http.Request) {
	e.recordForwarded(contractOK)
}

// recordForwarded는 넘기는 요청 하나의 계약 진단과 정책 판정을 센다.
func (e *entryObserver) recordForwarded(issue contractIssue) {
	anomaly, err := entryAnomaly(e.anomaly, issue)

	e.mu.Lock()
	defer e.mu.Unlock()
	e.observed++
	e.issues[issue]++
	if err != nil {
		e.failures++
	} else if anomaly {
		e.anomalies++
	}
}

// recordInjection은 입력 검사 한 번의 결과를 센다. 한 요청에서 여러 종류가 탐지되면 종류마다 센다.
func (e *entryObserver) recordInjection(i injectionResult) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := &e.injection
	t.inspected++
	if i.checked {
		t.checked++
	}
	if i.skipped {
		t.skipped++
	}
	if i.failed {
		t.failed++
	}
	if i.xss {
		t.xss++
	}
	if i.sqli {
		t.sqli++
	}
	if i.html {
		t.html++
	}
	if i.status != 0 {
		t.blocked++
	}
}

// recordContractDenial은 통문 명세 집행이 계약 위반으로 요청을 거절할 때 한 번 부른다.
// 전달한 요청의 관찰(observed, issues, anomalies)과 입력 검사의 누계는 바꾸지 않는다.
// 고정 범주에 없는 값은 내용을 남기지 않고 마지막 칸에 센다.
func (e *entryObserver) recordContractDenial(issue contractIssue) {
	i := slices.Index(denialReasons[:], issue)
	if i < 0 {
		i = len(denialReasons)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.denials[i]++
}

// report는 interval마다, 그리고 ctx가 끝날 때 마지막으로 한 번 누적 집계를 쓰고 돌아온다.
// 고정된 키와 정수만 쓴다. 쓰기 오류는 무시하고 다음 주기에 다시 쓴다.
func (e *entryObserver) report(ctx context.Context, w io.Writer, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			e.writeTotals(w)
			return
		case <-ticker.C:
			e.writeTotals(w)
		}
	}
}

// writeTotals는 값을 복사하고 잠금을 푼 뒤에 쓴다. 쓰기가 느려도 집계를 막지 않는다.
// 계약 집행 거절은 한 건이라도 있을 때만 별도 한 줄로 쓴다.
func (e *entryObserver) writeTotals(w io.Writer) {
	e.mu.Lock()
	observed, anomalies, failures, t, denials := e.observed, e.anomalies, e.failures, e.injection, e.denials
	e.mu.Unlock()
	fmt.Fprintf(w, "observed=%d contract_anomalies=%d decision_errors=%d"+
		" inspected=%d body_checked=%d body_skipped=%d inspection_errors=%d xss=%d sqli=%d html=%d blocked=%d\n",
		observed, anomalies, failures,
		t.inspected, t.checked, t.skipped, t.failed, t.xss, t.sqli, t.html, t.blocked)
	denials.write(w)
	e.guard.report(w)
}

// write는 거절 총수와 범주별 누계를 한 번에 쓴다. 거절이 없으면 쓰지 않는다.
func (t denialTotals) write(w io.Writer) {
	var total uint64
	var reasons []byte
	for i, count := range t {
		name := "other"
		if i < len(denialReasons) {
			name = string(denialReasons[i])
		}
		total += count
		reasons = fmt.Appendf(reasons, " denied_%s=%d", name, count)
	}
	if total != 0 {
		fmt.Fprintf(w, "contract_denied=%d%s\n", total, reasons)
	}
}

// entryIssue는 경로, 메서드, 파라미터만 대조한다.
// 프록시가 관측에서 뺀 파라미터는 누락으로 단정하지 않고, 다른 위반이 없으면 미지원으로 둔다.
func entryIssue(c *contract, r *http.Request) contractIssue {
	if c == nil || r == nil || r.URL == nil {
		return contractUnsupported
	}
	item, captures := c.match(r.URL.EscapedPath())
	if item == nil {
		return contractRoute
	}
	op, ok := item.operations[r.Method]
	if !ok {
		return contractMethod
	}
	visible := &parameterSet{query: op.parameters.query}
	for _, p := range op.parameters.list {
		if !entryHidden(p) {
			visible.list = append(visible.list, p)
		}
	}
	issue := visible.check(&request{Method: r.Method, URL: r.URL, Header: r.Header}, captures)
	if len(visible.list) < len(op.parameters.list) && issue.weight() < contractUnsupported.weight() {
		return contractUnsupported
	}
	return issue
}

// entryHidden은 프록시가 관측 전에 빼는 파라미터인지 본다.
func entryHidden(p parameter) bool {
	name := proxyName(p.name)
	switch p.in {
	case "header":
		return proxyTrusted.MatchString(name) || proxyCredential.MatchString(name)
	case "query":
		return proxyCredential.MatchString(name)
	}
	return false
}

// entryAnomaly는 Anomaly 사안만 판정한다. 확인하지 않은 인증·권한 값은 맥락에 넣지 않는다.
// 정책의 panic은 오류로 바꿔, 이미 끝난 계약 진단은 집계에 남게 한다.
func entryAnomaly(check rule, issue contractIssue) (anomaly bool, err error) {
	defer func() {
		if recover() != nil {
			anomaly, err = false, errPolicy
		}
	}()
	ctx := tm.NewContext()
	ctx.Set("request", map[string]any{"contractAnomaly": issue != contractOK})
	score, detail := check(ctx, nil)
	if _, failed := detail.(error); failed {
		return false, errPolicy
	}
	return score > 0, nil
}
