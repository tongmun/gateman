package gateman

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"gateman/internal/tangdown/cli/services/policy"
)

// enforceContract는 통문 요청을 명세와 대조해 거절할 HTTP 상태를 돌려준다. 0은 통과다.
// 입력 검사를 통과한 요청에만 부른다. file은 그 검사가 본문을 읽지 않고 흘려보내기로 한 파일이라는 뜻이다.
// 판정할 수 없으면 503으로 거절한다. 인증과 권한은 확인하지 않는다.
func (e *entryObserver) enforceContract(r *http.Request, file bool) (status int) {
	defer func() {
		// panic 값에는 입력이 섞일 수 있으므로 버린다.
		if recover() != nil {
			status = http.StatusServiceUnavailable
		}
	}()
	var body []byte
	if !file {
		var ok bool
		if body, ok = inspectedBytes(r); !ok {
			return http.StatusServiceUnavailable
		}
	}
	if e.contract == nil {
		return http.StatusServiceUnavailable
	}
	issue := enforcedIssue(e.registration.active(e.contract, time.Now()), r, body, file)
	allowed, err := ipPolicyHolds(policy.CheckingContractAllowed, map[string]any{"contractOK": issue == contractOK})
	switch {
	case err != nil, allowed != (issue == contractOK):
		return http.StatusServiceUnavailable
	case allowed:
		return 0
	}
	e.recordContractDenial(issue)
	return contractStatus(issue)
}

func contractStatus(issue contractIssue) int {
	switch issue {
	case contractRoute:
		return http.StatusNotFound
	case contractMethod:
		return http.StatusMethodNotAllowed
	case contractMedia:
		return http.StatusUnsupportedMediaType
	}
	return http.StatusBadRequest
}

// inspectedBytes는 입력 검사가 읽은 바이트를 돌려준다. 본문을 다시 읽지 않는다.
// 본문이 있는데 검사한 기록이 없으면 거짓이다.
func inspectedBytes(r *http.Request) ([]byte, bool) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return nil, true
	}
	inspected, ok := r.Body.(*inspectedBody)
	if !ok {
		return nil, false
	}
	return inspected.data, true
}

// enforcedIssue는 c.inspect에 WebSocket 종류, 정적 경로의 원문, 본문 매체의 파라미터, 파일 예외를 더해 본다.
func enforcedIssue(c *contract, r *http.Request, body []byte, file bool) contractIssue {
	item, captures := c.match(r.URL.EscapedPath())
	// 정적 경로는 다른 퍼센트 표기를 같은 경로로 받지 않는다. 표준 표기면 RawPath가 비어 있다.
	if item == nil || (item.static && strings.Contains(r.URL.RawPath, "%")) {
		return contractRoute
	}
	op, ok := item.operations[r.Method]
	if !ok {
		return contractMethod
	}
	socket := keySocket(r) || browserSocket(r)
	if socket != contractSocket(item, op) || (!socket && proxyUpgrading(r)) {
		return contractHeader
	}
	asked := &request{Method: r.Method, URL: r.URL, Header: r.Header}
	if file {
		// 본문 스키마만 건너뛴다. 명세가 두 쿼리를 선언하지 않았으면 판단할 수 없다.
		if !op.parameters.query["file"] || !op.parameters.query["offset"] {
			return contractUnsupported
		}
		return op.parameters.check(asked, captures)
	}
	if issue := c.inspect(asked, body); issue != contractOK {
		return issue
	}
	if inspectFilePut(r) { // 파일 예외의 조건을 갖추지 못한 요청이다.
		if len(body) == 0 {
			return contractBody
		}
		return contractMedia
	}
	if len(body) > 0 {
		_, params := inspectMedia(r)
		for name := range params { // charset의 값은 c.inspect가 확인했다.
			if name != "charset" {
				return contractMedia
			}
		}
	}
	return contractOK
}

// contractSocket은 x-yongol-observe에서 kind를 wss로 선언한 작업인지 본다.
// compileObserve는 wss에만 Upgrade 헤더를 요구한다.
func contractSocket(item *contractPathItem, op contractOperation) bool {
	return item.exact != "" && slices.ContainsFunc(op.parameters.list, func(p parameter) bool {
		return p.in == "header" && p.name == "upgrade" && p.required
	})
}
