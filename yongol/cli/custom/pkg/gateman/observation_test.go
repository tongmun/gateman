package gateman

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	tm "github.com/tangine/tangine/go/pkg/tangine"
)

// entryTestContract는 합성 명세의 old를 new로 한 번 바꿔 컴파일한다.
func entryTestContract(t *testing.T, old, new string) *contract {
	t.Helper()
	spec := strings.Replace(contractSpec, old, new, 1)
	if spec == contractSpec {
		t.Fatal("시험 명세가 바뀌지 않았다")
	}
	c, err := compileContract([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// entryTestMeta는 프록시와 같은 방식으로 인증정보를 뺀 관측 메타를 만든다.
func entryTestMeta(method, target string, header map[string]string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	for name, value := range header {
		r.Header.Set(name, value)
	}
	return proxyMeta(r)
}

func wantEntry(t *testing.T, e *entryObserver, issues map[contractIssue]uint64, anomalies, failures uint64) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !maps.Equal(e.issues, issues) || e.anomalies != anomalies || e.failures != failures {
		t.Errorf("집계 = %v, 이상 %d, 실패 %d, 기대 = %v, %d, %d",
			e.issues, e.anomalies, e.failures, issues, anomalies, failures)
	}
}

func TestEntryObserverIssues(t *testing.T) {
	plain := mustContract(t)
	const view = "      parameters:\n        - name: view\n"
	// 가려질 필수 항목을 앞에 두어 뒤의 위반을 덮지 않는지도 본다.
	hidden := entryTestContract(t, view, `      parameters:
        - name: access_token
          in: query
          required: true
          schema:
            type: string
        - name: X-Api-Key
          in: header
          required: true
          schema:
            type: string
        - name: X-User-Id
          in: header
          required: true
          schema:
            type: string
        - name: view
`)
	trace := map[string]string{"X-Trace": "ab12"}
	secret := map[string]string{"X-Trace": "ab12", "X-Api-Key": "synthetic", "Authorization": "Bearer synthetic"}
	for _, tc := range []struct {
		name           string
		contract       *contract
		method, target string
		header         map[string]string
		want           contractIssue
	}{
		{"계약 없음", nil, "GET", validTarget, trace, contractUnsupported},
		{"정상", plain, "GET", validTarget, trace, contractOK},
		{"없는 경로", plain, "GET", "/missing", nil, contractRoute},
		{"없는 메서드", plain, "DELETE", "/documents/7", nil, contractMethod},
		{"path 위반", plain, "GET", "/documents/0?view=full", trace, contractPath},
		{"query 위반", plain, "GET", "/documents/7?view=other", trace, contractQuery},
		{"header 누락", plain, "GET", validTarget, nil, contractHeader},
		{"query 중복", plain, "GET", validTarget + "&view=brief", trace, contractAmbiguous},
		{"추가 query", plain, "GET", validTarget + "&other=1", trace, contractExtra},
		{"선언하지 않은 인증정보", plain, "GET", validTarget + "&access_token=synthetic", secret, contractOK},
		{"가려진 필수 항목", hidden, "GET", validTarget + "&access_token=synthetic", secret, contractUnsupported},
		{"가려진 항목과 추가 query", hidden, "GET", validTarget + "&other=1", secret, contractUnsupported},
		{"가려진 항목과 다른 위반", hidden, "GET", "/documents/7?view=other", secret, contractQuery},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEntryObserver(tc.contract)
			e.observe(entryTestMeta(tc.method, tc.target, tc.header))
			anomalies := uint64(1)
			if tc.want == contractOK {
				anomalies = 0
			}
			wantEntry(t, e, map[contractIssue]uint64{tc.want: 1}, anomalies, 0)
		})
	}
}

// 통문은 원본 요청으로 집행한 결과를 세므로 관측에서 빠지는 OAuth query가 있어도 이상이 아니다.
// 웹사이트는 집행하지 않으므로 같은 요청을 여전히 미지원으로 관찰한다.
func TestEntryObserverEnforcedQuery(t *testing.T) {
	const (
		mark  = enforcementMarker
		login = "/v1/login?code=" + mark + "&state=" + mark
	)
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)

	c := enforcementContract(t)
	broken := func(tm.Context, tm.Backing) (float64, any) { return 1, errors.New(mark) }
	for _, tc := range []struct {
		name, mode, target  string
		anomaly             rule // nil이면 실제 정책
		status              int
		issues              map[contractIssue]uint64
		anomalies, failures uint64
		denied              contractIssue
	}{
		{"통문 OAuth query", serveModeTongmun, login, nil, http.StatusCreated,
			map[contractIssue]uint64{contractOK: 1}, 0, 0, contractOK},
		{"통문 query 없음", serveModeTongmun, "/v1/login/start", nil, http.StatusCreated,
			map[contractIssue]uint64{contractOK: 1}, 0, 0, contractOK},
		{"통문 정책 오류", serveModeTongmun, login, broken, http.StatusCreated,
			map[contractIssue]uint64{contractOK: 1}, 0, 1, contractOK},
		{"통문 미등록 query", serveModeTongmun, login + "&extra=" + mark, nil, http.StatusBadRequest,
			map[contractIssue]uint64{}, 0, 0, contractExtra},
		{"통문 중복 query", serveModeTongmun, login + "&code=" + mark, nil, http.StatusBadRequest,
			map[contractIssue]uint64{}, 0, 0, contractAmbiguous},
		{"웹사이트 OAuth query", serveModeWebsite, login, nil, http.StatusCreated,
			map[contractIssue]uint64{contractUnsupported: 1}, 1, 0, contractOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reached atomic.Int32
			h, e := injectionProxyHandler(t, tc.mode, c, func(w http.ResponseWriter, r *http.Request) {
				reached.Add(1)
				if r.RequestURI != tc.target {
					t.Error("원본이 받은 경로나 쿼리가 다름")
				}
				w.WriteHeader(http.StatusCreated)
			})
			if tc.anomaly != nil {
				e.anomaly = tc.anomaly
			}
			var forwarded int32
			if tc.status == http.StatusCreated {
				forwarded = 1
			}
			w := enforcementCase{method: http.MethodGet, target: tc.target}.send(h)
			if w.Code != tc.status || reached.Load() != forwarded {
				t.Errorf("상태 %d, 원본 도달 %d, want %d, %d", w.Code, reached.Load(), tc.status, forwarded)
			}
			wantEntry(t, e, tc.issues, tc.anomalies, tc.failures)
			wantDenials(t, e, tc.denied)
			var totals bytes.Buffer
			e.writeTotals(&totals)
			if !strings.HasPrefix(totals.String(), fmt.Sprintf("observed=%d ", forwarded)) {
				t.Errorf("관찰 수가 %d가 아님", forwarded)
			}
			if strings.Contains(totals.String()+fmt.Sprint(w.Header())+w.Body.String(), mark) {
				t.Error("집계나 응답에 요청 내용이 남음")
			}
		})
	}
	if logs.Len() != 0 {
		t.Errorf("표준 로그에 %d바이트가 남음", logs.Len())
	}
}

// entryTestBody는 본문을 건드리면 시험을 실패시킨다.
type entryTestBody struct{ t *testing.T }

func (b entryTestBody) Read([]byte) (int, error) {
	b.t.Error("본문을 읽었다")
	return 0, io.EOF
}

func (b entryTestBody) Close() error {
	b.t.Error("본문을 닫았다")
	return nil
}

func TestEntryObserverLeavesBody(t *testing.T) {
	e := newEntryObserver(entryTestContract(t, "  /notes:\n",
		"  /v1/files/content:\n    put:\n      responses: {}\n  /notes:\n"))
	for _, target := range []struct{ method, path string }{
		{http.MethodPut, "/v1/files/content"},
		{http.MethodPost, "/documents"}, // 본문과 매체 형식 위반은 원본이 확인한다.
	} {
		r := httptest.NewRequest(target.method, target.path, nil)
		r.Body, r.ContentLength = entryTestBody{t}, -1
		r.Header.Set("Content-Type", "application/octet-stream")
		e.observe(r)
	}
	wantEntry(t, e, map[contractIssue]uint64{contractOK: 2}, 0, 0)
}

func TestEntryObserverPolicyFailure(t *testing.T) {
	for name, broken := range map[string]rule{
		"panic": func(tm.Context, tm.Backing) (float64, any) { panic("synthetic") },
		"오류":    func(tm.Context, tm.Backing) (float64, any) { return 1, errors.New("synthetic") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEntryObserver(mustContract(t))
			e.anomaly = broken
			e.observe(entryTestMeta("GET", "/missing", nil))
			wantEntry(t, e, map[contractIssue]uint64{contractRoute: 1}, 0, 1)
		})
	}
}

// 계약 진단이 panic을 일으켜도 요청과 응답은 그대로 전달되고 실패 횟수만 남아야 한다.
func TestEntryObserverPanicKeepsForwarding(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)

	// 컴파일한 계약에는 없는 상태다. parameters가 nil이라 entryIssue가 panic을 일으킨다.
	e := newEntryObserver(&contract{routes: []contractPathItem{{
		segments:   []contractSegment{{literal: "broken"}},
		static:     true,
		operations: map[string]contractOperation{http.MethodPost: {}},
	}}})
	origin, roots := proxyTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, r.RequestURI+" "+string(body))
	})
	h := proxyTestHandler(t, origin, roots, e.observe)
	send := func(target string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader("synthetic-body"))
		r.Host = proxyTestHost
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusCreated || w.Body.String() != target+" synthetic-body" {
			t.Errorf("전달이 바뀜: 상태 %d, 본문 %q", w.Code, w.Body)
		}
	}
	send("/broken?q=synthetic")
	send("/broken?q=synthetic")
	wantEntry(t, e, map[contractIssue]uint64{}, 0, 2)

	send("/missing") // 실패한 뒤에도 관찰을 이어 간다.
	wantEntry(t, e, map[contractIssue]uint64{contractRoute: 1}, 1, 2)
	if logs.Len() != 0 {
		t.Errorf("표준 로그에 %d바이트가 남음", logs.Len())
	}
}

func TestEntryObserverConcurrentAndSeparate(t *testing.T) {
	c := mustContract(t)
	busy, idle := newEntryObserver(c), newEntryObserver(c)
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 50 {
				busy.observe(entryTestMeta("GET", "/documents/summary", nil))
				busy.observe(entryTestMeta("GET", "/missing", nil))
			}
		})
	}
	workers.Wait()
	wantEntry(t, busy, map[contractIssue]uint64{contractOK: 400, contractRoute: 400}, 400, 0)
	wantEntry(t, idle, map[contractIssue]uint64{}, 0, 0)
}

// entryTestWriter는 쓰기를 한 번씩 따로 기록하고 err를 돌려준다.
type entryTestWriter struct {
	writes []string
	err    error
	before func()
}

func (w *entryTestWriter) Write(p []byte) (int, error) {
	if w.before != nil {
		w.before()
	}
	w.writes = append(w.writes, string(p))
	if w.err != nil {
		return 0, w.err
	}
	return len(p), nil
}

// 쓰기가 매번 실패해도 주기마다 한 줄, 취소 즉시 마지막 한 줄을 쓰고 끝나야 한다.
// 출력 전체를 고정된 문자열과 비교해 요청 값이 섞이지 않음을 확인한다.
func TestEntryReportLines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// parameters가 nil인 경로는 진단 중 panic을 일으킨다.
		e := newEntryObserver(&contract{routes: []contractPathItem{{
			segments:   []contractSegment{{literal: "broken"}},
			static:     true,
			operations: map[string]contractOperation{http.MethodPost: {}},
		}}})
		send := func(target string) {
			r := httptest.NewRequest(http.MethodPost, target, strings.NewReader("synthetic-body"))
			r.Header.Set("Authorization", "Bearer synthetic")
			r.Header.Set("X-Forwarded-For", "192.0.2.77")
			e.observe(r)
		}
		w := &entryTestWriter{err: errors.New("synthetic")}
		w.before = func() {
			// 이 시점에는 observe를 부르는 고루틴이 없으므로 잠겨 있으면 report가 잡은 것이다.
			if !e.mu.TryLock() {
				t.Error("쓰는 동안 잠금을 잡고 있다")
				return
			}
			e.mu.Unlock()
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			e.report(ctx, w, time.Minute)
		}()

		send("/broken?phone=synthetic")
		send("/missing?token=synthetic")
		time.Sleep(2*time.Minute + time.Second)
		synctest.Wait()

		e.anomaly = func(tm.Context, tm.Backing) (float64, any) { return 1, errors.New("synthetic") }
		send("/missing?token=synthetic")
		e.recordInjection(injectionResult{checked: true, sqli: true, status: http.StatusForbidden})
		cancel()
		synctest.Wait() // 가짜 시계는 흐르지 않으므로 다음 주기를 기다리면 끝나지 않는다.
		select {
		case <-done:
		default:
			t.Fatal("취소 즉시 끝나지 않았다")
		}
		want := []string{
			"observed=2 contract_anomalies=1 decision_errors=1 inspected=0 body_checked=0 body_skipped=0 inspection_errors=0 xss=0 sqli=0 html=0 blocked=0\n",
			"observed=2 contract_anomalies=1 decision_errors=1 inspected=0 body_checked=0 body_skipped=0 inspection_errors=0 xss=0 sqli=0 html=0 blocked=0\n",
			"observed=3 contract_anomalies=1 decision_errors=2 inspected=1 body_checked=1 body_skipped=0 inspection_errors=0 xss=0 sqli=1 html=0 blocked=1\n",
		}
		if !slices.Equal(w.writes, want) {
			t.Errorf("출력 = %q, 기대 = %q", w.writes, want)
		}
	})
}

// 검사 결과는 종류별로 따로 세고, 전달을 시도한 요청의 집계는 건드리지 않아야 한다.
func TestEntryRecordInjection(t *testing.T) {
	const forwarded = "observed=0 contract_anomalies=0 decision_errors=0 "
	for _, tc := range []struct {
		name   string
		result injectionResult
		want   string
	}{
		{"본문 검사 통과", injectionResult{checked: true},
			"inspected=1 body_checked=1 body_skipped=0 inspection_errors=0 xss=0 sqli=0 html=0 blocked=0\n"},
		{"본문 제외 통과", injectionResult{skipped: true},
			"inspected=1 body_checked=0 body_skipped=1 inspection_errors=0 xss=0 sqli=0 html=0 blocked=0\n"},
		{"XSS", injectionResult{checked: true, xss: true, status: http.StatusForbidden},
			"inspected=1 body_checked=1 body_skipped=0 inspection_errors=0 xss=1 sqli=0 html=0 blocked=1\n"},
		{"SQL Injection", injectionResult{checked: true, sqli: true, status: http.StatusForbidden},
			"inspected=1 body_checked=1 body_skipped=0 inspection_errors=0 xss=0 sqli=1 html=0 blocked=1\n"},
		{"HTML", injectionResult{checked: true, html: true, status: http.StatusForbidden},
			"inspected=1 body_checked=1 body_skipped=0 inspection_errors=0 xss=0 sqli=0 html=1 blocked=1\n"},
		{"여러 종류", injectionResult{checked: true, xss: true, sqli: true, html: true, status: http.StatusForbidden},
			"inspected=1 body_checked=1 body_skipped=0 inspection_errors=0 xss=1 sqli=1 html=1 blocked=1\n"},
		{"형식 오류", injectionResult{failed: true, status: http.StatusBadRequest},
			"inspected=1 body_checked=0 body_skipped=0 inspection_errors=1 xss=0 sqli=0 html=0 blocked=1\n"},
		{"크기 초과", injectionResult{failed: true, status: http.StatusRequestEntityTooLarge},
			"inspected=1 body_checked=0 body_skipped=0 inspection_errors=1 xss=0 sqli=0 html=0 blocked=1\n"},
		{"매체 형식 오류", injectionResult{failed: true, status: http.StatusUnsupportedMediaType},
			"inspected=1 body_checked=0 body_skipped=0 inspection_errors=1 xss=0 sqli=0 html=0 blocked=1\n"},
		{"내부 오류", injectionResult{failed: true, status: http.StatusServiceUnavailable},
			"inspected=1 body_checked=0 body_skipped=0 inspection_errors=1 xss=0 sqli=0 html=0 blocked=1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEntryObserver(nil)
			e.recordInjection(tc.result)
			var out bytes.Buffer
			e.writeTotals(&out)
			if got, want := out.String(), forwarded+tc.want; got != want {
				t.Errorf("출력 = %q, 기대 = %q", got, want)
			}
		})
	}
}

// 관찰과 출력이 겹쳐도 누계가 줄지 않고 마지막 줄에 모두 반영되어야 한다. 경합 검사(-race)와 함께 쓴다.
func TestEntryReportConcurrent(t *testing.T) {
	e := newEntryObserver(mustContract(t))
	w := &entryTestWriter{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.report(ctx, w, 100*time.Microsecond)
	}()
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 200 {
				e.observe(entryTestMeta("GET", "/documents/summary", nil))
				e.observe(entryTestMeta("GET", "/missing", nil))
				e.recordInjection(injectionResult{checked: true, xss: true, sqli: true, html: true, status: http.StatusForbidden})
				e.recordInjection(injectionResult{skipped: true})
				e.recordInjection(injectionResult{failed: true, status: http.StatusServiceUnavailable})
			}
		})
	}
	workers.Wait()
	cancel()
	<-done

	const format = "observed=%d contract_anomalies=%d decision_errors=%d" +
		" inspected=%d body_checked=%d body_skipped=%d inspection_errors=%d xss=%d sqli=%d html=%d blocked=%d\n"
	var last, lastInspected uint64
	for _, line := range w.writes {
		var observed, anomalies, failures uint64
		var inspected, checked, skipped, failed, xss, sqli, html, blocked uint64
		if _, err := fmt.Sscanf(line, format, &observed, &anomalies, &failures,
			&inspected, &checked, &skipped, &failed, &xss, &sqli, &html, &blocked); err != nil ||
			line != fmt.Sprintf(format, observed, anomalies, failures,
				inspected, checked, skipped, failed, xss, sqli, html, blocked) {
			t.Fatalf("형식이 다른 줄 %q", line)
		}
		if observed < last || anomalies > observed || failures != 0 {
			t.Errorf("집계가 어긋난 줄 %q, 직전 누계 %d", line, last)
		}
		// 한 결과의 값들은 한 줄에 함께 반영되어야 한다.
		if inspected < lastInspected || inspected != checked+skipped+failed || blocked != checked+failed ||
			xss != checked || sqli != checked || html != checked {
			t.Errorf("검사 집계가 어긋난 줄 %q, 직전 누계 %d", line, lastInspected)
		}
		last, lastInspected = observed, inspected
	}
	if got, want := w.writes[len(w.writes)-1], fmt.Sprintf(format, 3200, 1600, 0,
		4800, 1600, 1600, 1600, 1600, 1600, 1600, 3200); got != want {
		t.Errorf("마지막 줄 = %q, 기대 = %q", got, want)
	}
}
