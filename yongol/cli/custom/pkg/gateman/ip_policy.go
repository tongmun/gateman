package gateman

import (
	"net/http"

	"gateman/internal/tangdown/cli/services/policy"

	tm "github.com/tangine/tangine/go/pkg/tangine"
)

// ipViolation은 입력 검사 결과가 IP 차단 대상 위반인지 판정한다.
// 오류가 있으면 위반으로 보지 않는다.
func ipViolation(i injectionResult) (bool, error) {
	return ipPolicyHolds(policy.CheckingIPViolation, map[string]any{
		"injected": i.xss || i.sqli,
		"denied":   i.status == http.StatusForbidden,
		"failed":   i.failed,
	})
}

// ipWAFEligible은 이번에 확정한 차단 기간(초)이 WAF 등록 대상인지 판정한다.
// 기준 시간은 정책 문서가 정한다. 누적 시간이나 남은 시간을 넘기지 않는다.
func ipWAFEligible(seconds int64) (bool, error) {
	return ipPolicyHolds(policy.CheckingIPWAF, map[string]any{"durationSeconds": seconds})
}

// ipPolicyHolds는 사안 하나를 판정한다. 정책의 panic과 오류는 내용을 버리고 errPolicy로 바꾼다.
func ipPolicyHolds(check rule, facts map[string]any) (holds bool, err error) {
	defer func() {
		if recover() != nil {
			holds, err = false, errPolicy
		}
	}()
	ctx := tm.NewContext()
	ctx.Set("request", facts)
	return injectionHolds(check, ctx)
}
