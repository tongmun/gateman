package gateman

import (
	"errors"
	"net/url"
	"strings"
	"time"

	tm "github.com/tangine/tangine/go/pkg/tangine"
)

// Funcs는 Tangdown에서 부르는 함수 목록이다.
var Funcs = tm.Registry{
	"CheckRequest": {Fn: CheckRequest, Usage: "in:\n  input: string\nout:\n  result: any\n"},
	"Serve":        {Fn: Serve},
	"ReadPage":     {Fn: ReadPage, Usage: "in: {request: object}\nout: {content: string, policy: string}\n"},
	"LocalWeb":     {Fn: LocalWeb, Usage: "in: {}\n"},
	"OpenLocal":    {Fn: OpenLocal},
	"CloseLocal":   {Fn: CloseLocal},
}

// errInput은 입력의 내용이나 원래 오류를 담지 않는다.
var errInput = errors.New("gateman: 합성 입력 형식 오류")

// syntheticInput은 합성 요청 한 건이다.
type syntheticInput struct {
	spec, body         string
	request            request
	authorized, within bool
}

// CheckRequest는 합성 요청 한 건을 관찰 모드로 판정한다. 아무것도 집행하거나 저장하지 않는다.
func CheckRequest(ctx tm.Context, b tm.Backing) error {
	input, err := tm.Arg[string](ctx, b, "input")
	if err != nil {
		return errInput
	}
	result, err := checkSynthetic(input)
	if err != nil {
		return err
	}
	return b.Set(ctx, "result", result)
}

// checkSynthetic은 등록 PC가 2단계 인증을 마쳤다고 가정한다. 권한과 한도는 입력에서만 받는다.
func checkSynthetic(input string) (map[string]any, error) {
	in, err := parseSynthetic(input)
	if err != nil {
		return nil, err
	}
	c, err := compileContract([]byte(in.spec))
	if err != nil {
		return nil, err // 명세 내용이 없는 고정 오류다.
	}

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	g := newGate(newLedger(clock, 1, time.Minute, time.Minute), newQueue(1, 0, 0, time.Minute, clock), false)
	v := g.checkHTTP(observation{
		event: 1, ip: 1, policy: 1,
		service: serviceTongmun, actor: actorPC,
		registeredIP: true, google: true, secondFactor: true,
		authorized: in.authorized, within: in.within,
		policyValid: true, clockValid: true,
		read:  in.request.Method == "GET" || in.request.Method == "HEAD",
		known: true,
	}, c, &in.request, []byte(in.body))
	if v.err != nil {
		return nil, v.err
	}
	return map[string]any{
		"allowed": v.allowed,
		"admit":   v.admit,
		"issue":   string(v.issue),
		"anomaly": v.anomaly,
		"limit":   v.limit,
		"review":  v.review,
		"retry":   v.retry,
	}, nil
}

// parseSynthetic은 키의 대소문자까지 대조하고 중복·추가 키와 다른 자료형을 거절한다.
func parseSynthetic(input string) (syntheticInput, error) {
	var in syntheticInput
	value, issue := decodeBody([]byte(input))
	fields, ok := value.(map[string]any)
	if issue != contractOK || !ok {
		return syntheticInput{}, errInput
	}
	for _, name := range []string{"synthetic", "spec", "method", "target", "authorized", "within"} {
		if _, exists := fields[name]; !exists {
			return syntheticInput{}, errInput
		}
	}
	for name, field := range fields {
		switch name {
		case "synthetic":
			ok = field == true
		case "spec":
			in.spec, ok = field.(string)
		case "method":
			in.request.Method, ok = field.(string)
			ok = ok && in.request.Method != ""
		case "target":
			in.request.URL, ok = syntheticTarget(field)
		case "headers":
			in.request.Header, ok = syntheticHeaders(field)
		case "body":
			in.body, ok = field.(string)
		case "authorized":
			in.authorized, ok = field.(bool)
		case "within":
			in.within, ok = field.(bool)
		default:
			ok = false
		}
		if !ok {
			return syntheticInput{}, errInput
		}
	}
	return in, nil
}

// syntheticTarget은 호스트 없이 /로 시작하는 요청 대상만 받는다.
func syntheticTarget(field any) (*url.URL, bool) {
	target, ok := field.(string)
	if !ok || !strings.HasPrefix(target, "/") {
		return nil, false
	}
	u, err := url.ParseRequestURI(target)
	return u, err == nil
}

func syntheticHeaders(field any) (map[string][]string, bool) {
	object, ok := field.(map[string]any)
	if !ok {
		return nil, false
	}
	headers := make(map[string][]string, len(object))
	for name, raw := range object {
		items, ok := raw.([]any)
		if !ok {
			return nil, false
		}
		for _, item := range items {
			value, ok := item.(string)
			if !ok {
				return nil, false
			}
			headers[name] = append(headers[name], value)
		}
	}
	return headers, true
}
