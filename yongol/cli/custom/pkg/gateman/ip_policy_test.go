package gateman

import (
	"errors"
	"math"
	"net/http"
	"testing"

	"gateman/internal/tangdown/cli/services/policy"

	tm "github.com/tangine/tangine/go/pkg/tangine"
)

func TestIPViolation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result injectionResult
		want   bool
	}{
		{"XSS", injectionResult{checked: true, xss: true, status: http.StatusForbidden}, true},
		{"SQLi", injectionResult{checked: true, sqli: true, status: http.StatusForbidden}, true},
		{"본문 제외 요청의 쿼리 SQLi", injectionResult{skipped: true, sqli: true, status: http.StatusForbidden}, true},
		{"XSS와 HTML", injectionResult{checked: true, xss: true, html: true, status: http.StatusForbidden}, true},
		{"세 가지 동시", injectionResult{checked: true, xss: true, sqli: true, html: true, status: http.StatusForbidden}, true},
		{"HTML만", injectionResult{checked: true, html: true, status: http.StatusForbidden}, false},
		{"근거 없는 403", injectionResult{checked: true, status: http.StatusForbidden}, false},
		{"통과", injectionResult{checked: true}, false},
		{"영값", injectionResult{}, false},
		{"404", injectionResult{checked: true, status: http.StatusNotFound}, false},
		{"탐지와 404", injectionResult{checked: true, xss: true, status: http.StatusNotFound}, false},
		{"탐지했지만 거절 안 함", injectionResult{checked: true, sqli: true}, false},
		{"탐지와 형식 위반", injectionResult{xss: true, failed: true, status: http.StatusBadRequest}, false},
		{"탐지와 크기 초과", injectionResult{sqli: true, failed: true, status: http.StatusRequestEntityTooLarge}, false},
		{"탐지와 매체 형식 위반", injectionResult{xss: true, failed: true, status: http.StatusUnsupportedMediaType}, false},
		{"내부 오류", injectionResult{failed: true, status: http.StatusServiceUnavailable}, false},
		{"403이지만 검사 실패", injectionResult{xss: true, sqli: true, failed: true, status: http.StatusForbidden}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ipViolation(tc.result)
			if err != nil {
				t.Fatal("정책 판정 실패")
			}
			if got != tc.want {
				t.Fatalf("got %t, want %t", got, tc.want)
			}
		})
	}
}

func TestIPWAFEligible(t *testing.T) {
	for _, tc := range []struct {
		name    string
		seconds int64
		want    bool
	}{
		{"최솟값", math.MinInt64, false},
		{"음수", -1920, false},
		{"0", 0, false},
		{"1분", 60, false},
		{"16분", 960, false},
		{"32분 직전", 1919, false},
		{"32분", 1920, true},
		{"32분 직후", 1921, true},
		{"64분", 3840, true},
		{"최댓값", math.MaxInt64, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ipWAFEligible(tc.seconds)
			if err != nil {
				t.Fatal("정책 판정 실패")
			}
			if got != tc.want {
				t.Fatalf("got %t, want %t", got, tc.want)
			}
		})
	}
}

// 사실이 빠지면 오류 여부와 관계없이 성립하지 않아야 한다.
func TestIPPolicyMissingFacts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		check rule
		facts map[string]any
	}{
		{"위반 사실 없음", policy.CheckingIPViolation, map[string]any{}},
		{"탐지 여부 없음", policy.CheckingIPViolation, map[string]any{"denied": true, "failed": false}},
		{"거절 여부 없음", policy.CheckingIPViolation, map[string]any{"injected": true, "failed": false}},
		{"실패 여부 없음", policy.CheckingIPViolation, map[string]any{"injected": true, "denied": true}},
		{"기간 사실 없음", policy.CheckingIPWAF, map[string]any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := ipPolicyHolds(tc.check, tc.facts); got {
				t.Fatal("빠진 사실로 사안이 성립함")
			}
		})
	}
}

func TestIPPolicyHoldsErrors(t *testing.T) {
	for _, tc := range []struct {
		name  string
		check rule
	}{
		{"정책 오류", func(tm.Context, tm.Backing) (float64, any) { return 1, errors.New("synthetic-cause") }},
		{"정책 panic", func(tm.Context, tm.Backing) (float64, any) { panic("synthetic-cause") }},
		{"정책 없음", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// 원래 오류의 내용이 새지 않도록 errPolicy 자체여야 한다.
			if got, err := ipPolicyHolds(tc.check, map[string]any{}); got || err != errPolicy {
				t.Fatal("정책 오류를 안전하게 처리하지 않음")
			}
		})
	}
}
