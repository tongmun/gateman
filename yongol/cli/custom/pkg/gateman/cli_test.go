package gateman

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// syntheticJSON은 정상 조회 입력을 바꿔 JSON으로 만든다.
func syntheticJSON(t *testing.T, change func(map[string]any)) string {
	t.Helper()
	fields := map[string]any{
		"synthetic":  true,
		"spec":       contractSpec,
		"method":     "GET",
		"target":     validTarget,
		"headers":    map[string]any{"X-Trace": []string{"ab12"}},
		"authorized": true,
		"within":     true,
	}
	if change != nil {
		change(fields)
	}
	text, err := json.Marshal(fields)
	if err != nil {
		t.Fatal("합성 입력을 만들지 못했다")
	}
	return string(text)
}

func TestCheckSynthetic(t *testing.T) {
	note := func(body string) func(map[string]any) {
		return func(m map[string]any) {
			m["method"], m["target"], m["body"] = "POST", "/notes", body
			m["headers"] = map[string]any{"content-type": []string{"application/json"}}
		}
	}
	set := func(name string, value any) func(map[string]any) {
		return func(m map[string]any) { m[name] = value }
	}
	cases := []struct {
		name           string
		change         func(map[string]any)
		allowed, admit bool
		issue          contractIssue
	}{
		{"정상 조회", nil, true, true, contractOK},
		{"정상 본문", note(`{"text":"a"}`), true, true, contractOK},
		{"본문 위반은 관찰만", note(`{"text":1}`), true, false, contractBody},
		{"없는 경로는 관찰만", set("target", "/missing"), true, false, contractRoute},
		{"헤더 생략", func(m map[string]any) { delete(m, "headers") }, true, false, contractHeader},
		{"추가 query", set("target", validTarget+"&other=1"), true, true, contractExtra},
		{"권한 없음", set("authorized", false), false, false, contractOK},
		{"절대 한도 초과", set("within", false), false, false, contractOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := checkSynthetic(syntheticJSON(t, tc.change))
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"allowed": tc.allowed, "admit": tc.admit,
				"issue": string(tc.issue), "anomaly": tc.issue != contractOK,
				"limit": false, "review": false, "retry": false,
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}

func TestCheckSyntheticRejectsInput(t *testing.T) {
	valid := syntheticJSON(t, nil)
	inputs := map[string]string{
		"빈 입력":     "",
		"객체 아님":    "[]",
		"null":     "null",
		"뒤따르는 자료":  valid + "{}",
		"중복 키":     `{"within":true,` + valid[1:],
		"중복 헤더 이름": strings.Replace(valid, `"X-Trace":`, `"X-Trace":["cd34"],"X-Trace":`, 1),
	}
	for _, name := range []string{"synthetic", "spec", "method", "target", "authorized", "within"} {
		inputs[name+" 누락"] = syntheticJSON(t, func(m map[string]any) { delete(m, name) })
	}
	for _, name := range []string{"synthetic", "spec", "method", "target", "headers", "body", "authorized", "within"} {
		inputs[name+" null"] = syntheticJSON(t, func(m map[string]any) { m[name] = nil })
	}
	for name, change := range map[string]func(map[string]any){
		"합성 아님":      func(m map[string]any) { m["synthetic"] = false },
		"합성 표시 문자열":  func(m map[string]any) { m["synthetic"] = "true" },
		"추가 키":       func(m map[string]any) { m["other"] = 1 },
		"키 대소문자":     func(m map[string]any) { delete(m, "within"); m["Within"] = true },
		"권한 문자열":     func(m map[string]any) { m["authorized"] = "true" },
		"빈 메서드":      func(m map[string]any) { m["method"] = "" },
		"호스트가 있는 대상": func(m map[string]any) { m["target"] = "https://example.invalid/notes" },
		"깨진 대상":      func(m map[string]any) { m["target"] = "/%zz" },
		"헤더 값 문자열":   func(m map[string]any) { m["headers"] = map[string]any{"X-Trace": "ab12"} },
		"헤더 값 숫자":    func(m map[string]any) { m["headers"] = map[string]any{"X-Trace": []int{1}} },
		"본문 객체":      func(m map[string]any) { m["body"] = map[string]any{} },
	} {
		inputs[name] = syntheticJSON(t, change)
	}
	for name, input := range inputs {
		t.Run(name, func(t *testing.T) {
			if got, err := checkSynthetic(input); got != nil || err != errInput {
				t.Fatalf("got %v, %v, 기대 = %v", got, err, errInput)
			}
		})
	}
}

func TestCheckSyntheticHidesSpec(t *testing.T) {
	const marker = "secretmarker"
	got, err := checkSynthetic(syntheticJSON(t, func(m map[string]any) {
		m["spec"] = strings.Replace(contractSpec, "info:", "info: ["+marker, 1)
	}))
	if got != nil || err != errContractDocument {
		t.Fatal("고정된 명세 오류를 돌려주지 않았다")
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatal("오류에 명세 내용이 남았다")
	}
}
