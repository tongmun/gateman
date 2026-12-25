package gateman

import (
	"net/http"

	"gateman/internal/tangdown/cli/services/policy"

	libinjection "github.com/corazawaf/libinjection-go"
	tm "github.com/tangine/tangine/go/pkg/tangine"
)

// injectionResult에는 입력의 원문, 값, 위치, 지문을 담지 않는다.
// status는 거절할 때 돌려줄 HTTP 상태이고 0은 거절할 근거가 없다는 뜻이다.
type injectionResult struct {
	checked, skipped, xss, sqli, html, failed bool
	status                                    int
}

// evaluateInjection은 요청의 문자열을 검사하고 XSS, SQLi, HTML 사안을 정책으로 판정한다.
// allowHTML이 참인 JSON 문자열 값은 HTML과 XSS만 면제한다. 서비스가 그 값을 정제한다는 전제다.
// 상태는 내부 오류 503, 파싱 오류, 위협 403 순으로 우선한다.
func evaluateInjection(r *http.Request, tongmun bool, allowHTML func(string) bool) (result injectionResult) {
	defer func() {
		// panic 값에는 입력이 섞일 수 있으므로 버린다.
		if recover() != nil {
			result = injectionResult{failed: true, status: http.StatusServiceUnavailable}
		}
	}()

	// 이미 확인한 위협은 다시 검사하지 않는다.
	var xss, sqli, html bool
	checked, skipped, status := inspectFields(r, tongmun, func(value, pointer string) {
		if value == "" {
			return
		}
		if !sqli {
			sqli, _ = libinjection.IsSQLi(value)
		}
		if (xss && html) || (allowHTML != nil && pointer != "" && allowHTML(pointer)) {
			return
		}
		html = html || hasHTML(value)
		xss = xss || libinjection.IsXSS(value)
	})
	result = injectionResult{checked: checked, skipped: skipped, failed: status != 0, status: status}

	ctx := tm.NewContext()
	ctx.Set("request", map[string]any{"xss": xss, "sqli": sqli, "html": html})
	for _, c := range []struct {
		check rule
		out   *bool
	}{
		{policy.CheckingXSS, &result.xss},
		{policy.CheckingSQLi, &result.sqli},
		{policy.CheckingHTML, &result.html},
	} {
		holds, err := injectionHolds(c.check, ctx)
		if err != nil {
			return injectionResult{failed: true, status: http.StatusServiceUnavailable}
		}
		*c.out = holds
	}
	if status == 0 && (result.xss || result.sqli || result.html) {
		result.status = http.StatusForbidden
	}
	return result
}

// injectionHolds는 사안 하나의 성립 여부를 돌려준다. 원래 오류의 내용은 담지 않는다.
func injectionHolds(check rule, ctx tm.Context) (bool, error) {
	score, detail := check(ctx, nil)
	if _, failed := detail.(error); failed {
		return false, errPolicy
	}
	return score > 0, nil
}
