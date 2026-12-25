package gateman

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const denialTestZero = "observed=0 contract_anomalies=0 decision_errors=0 inspected=0 body_checked=0 body_skipped=0" +
	" inspection_errors=0 xss=0 sqli=0 html=0 blocked=0\n"

// 범주마다 자기 칸만 늘고, 고정 범주에 없는 값은 내용 없이 other로만 남아야 한다.
func TestContractDenialReasons(t *testing.T) {
	const zero = " denied_route=0 denied_method=0 denied_path=0 denied_query=0 denied_header=0 denied_body=0" +
		" denied_media=0 denied_ambiguous=0 denied_extra=0 denied_unsupported=0 denied_other=0\n"
	for _, tc := range []struct {
		issue contractIssue
		key   string
	}{
		{contractRoute, "route"},
		{contractMethod, "method"},
		{contractPath, "path"},
		{contractQuery, "query"},
		{contractHeader, "header"},
		{contractBody, "body"},
		{contractMedia, "media"},
		{contractAmbiguous, "ambiguous"},
		{contractExtra, "extra"},
		{contractUnsupported, "unsupported"},
		{contractOK, "other"},
		{contractIssue("synthetic-private\nvalue"), "other"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			e := newEntryObserver(nil)
			e.recordContractDenial(tc.issue)
			e.recordContractDenial(tc.issue)
			var out bytes.Buffer
			e.writeTotals(&out)
			want := denialTestZero + "contract_denied=2" +
				strings.Replace(zero, " denied_"+tc.key+"=0", " denied_"+tc.key+"=2", 1)
			if got := out.String(); got != want {
				t.Errorf("출력 = %q, 기대 = %q", got, want)
			}
		})
	}
}

// 거절이 없으면 기존 한 줄 그대로이고, 관찰만으로는 거절 줄이 생기지 않아야 한다.
func TestContractDenialSilentWithoutDenial(t *testing.T) {
	e := newEntryObserver(mustContract(t))
	var out bytes.Buffer
	e.writeTotals(&out)
	if got := out.String(); got != denialTestZero {
		t.Errorf("출력 = %q, 기대 = %q", got, denialTestZero)
	}

	out.Reset()
	e.observe(entryTestMeta(http.MethodGet, "/missing", nil))
	e.writeTotals(&out)
	want := strings.Replace(denialTestZero, "observed=0 contract_anomalies=0", "observed=1 contract_anomalies=1", 1)
	if got := out.String(); got != want {
		t.Errorf("관찰 뒤 출력 = %q, 기대 = %q", got, want)
	}
}

// 거절 집계는 전달한 요청의 관찰과 입력 검사 누계를 건드리지 않아야 한다.
func TestContractDenialSeparateFromObservation(t *testing.T) {
	e := newEntryObserver(mustContract(t))
	e.observe(entryTestMeta(http.MethodGet, "/missing", nil))
	e.recordInjection(injectionResult{checked: true})
	e.recordContractDenial(contractBody)

	wantEntry(t, e, map[contractIssue]uint64{contractRoute: 1}, 1, 0)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.observed != 1 {
		t.Errorf("관찰 수 = %d, 기대 = 1", e.observed)
	}
	if want := (injectionTotals{inspected: 1, checked: 1}); e.injection != want {
		t.Errorf("입력 검사 누계 = %+v, 기대 = %+v", e.injection, want)
	}
}

// 거절과 출력이 겹쳐도 마지막 줄에 모두 반영되어야 한다. 경합 검사(-race)와 함께 쓴다.
func TestContractDenialConcurrent(t *testing.T) {
	e := newEntryObserver(nil)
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
				e.recordContractDenial(contractRoute)
				e.recordContractDenial(contractMedia)
			}
		})
	}
	workers.Wait()
	cancel()
	<-done

	want := []string{
		denialTestZero,
		"contract_denied=3200 denied_route=1600 denied_method=0 denied_path=0 denied_query=0 denied_header=0 denied_body=0" +
			" denied_media=1600 denied_ambiguous=0 denied_extra=0 denied_unsupported=0 denied_other=0\n",
	}
	if len(w.writes) < 2 || !slices.Equal(w.writes[len(w.writes)-2:], want) {
		t.Errorf("마지막 출력이 기대 %q와 다름, 쓰기 %d번", want, len(w.writes))
	}
}
