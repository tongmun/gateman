package gateman

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	tm "github.com/tangine/tangine/go/pkg/tangine"
)

// 널리 알려진 표준 합성 문구만 쓴다. 실패 메시지에는 사례 이름과 판정만 남긴다.
const (
	injectionTestHTML = `<b>x</b>`
	injectionTestAttr = `x onerror=x` // 태그가 없는 XSS
	injectionTestXSS  = `<script>alert(1)</script>`
	injectionTestSQLi = `1' OR '1'='1`
)

func injectionTestQuery(values ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://gate.example/", nil)
	r.URL.RawQuery = url.Values{"q": values}.Encode()
	return r
}

func injectionTestBody(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "https://gate.example/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return r
}

func injectionTestJSON(t testing.TB, document any) *http.Request {
	t.Helper()
	body, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return injectionTestBody(string(body))
}

func TestEvaluateInjectionThreats(t *testing.T) {
	for _, tc := range []struct {
		name            string
		values          []string
		xss, sqli, html bool
	}{
		{"HTML만", []string{injectionTestHTML}, false, false, true},
		{"XSS만", []string{injectionTestAttr}, true, false, false},
		{"SQLi만", []string{injectionTestSQLi}, false, true, false},
		{"HTML과 XSS", []string{injectionTestXSS}, true, false, true},
		{"HTML과 SQLi", []string{injectionTestHTML, injectionTestSQLi}, false, true, true},
		{"세 가지 동시", []string{injectionTestSQLi, injectionTestXSS}, true, true, true},
		{"정상 값 뒤의 위협", []string{"", "정상", injectionTestSQLi}, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateInjection(injectionTestQuery(tc.values...), false, nil)
			if got.xss != tc.xss || got.sqli != tc.sqli || got.html != tc.html ||
				got.failed || got.status != http.StatusForbidden {
				t.Fatalf("쿼리 판정이 다름: %+v", got)
			}
			got = evaluateInjection(injectionTestJSON(t, tc.values), false, nil)
			want := injectionResult{checked: true, xss: tc.xss, sqli: tc.sqli, html: tc.html, status: http.StatusForbidden}
			if got != want {
				t.Fatalf("JSON 판정 = %+v, want %+v", got, want)
			}
		})
	}
}

func TestEvaluateInjectionNormal(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"빈 값", ""},
		{"작다", "a < b"},
		{"크거나 같다", "x >= 10"},
		{"숫자 비교", "5 > 3"},
		{"영어 문장", "The quick brown fox jumps over the lazy dog"},
		{"한글 문장", "내일 오전 회의 자료를 확인해 주세요"},
		{"한글 이름", "가나다"},
		{"작은따옴표 이름", "O'Example"},
		{"앰퍼샌드", "R&D"},
		{"여러 줄", "첫째 줄\n둘째 줄"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateInjection(injectionTestQuery(tc.value), false, nil)
			if got.xss || got.sqli || got.html || got.failed || got.status != 0 {
				t.Fatalf("쿼리 오탐: %+v", got)
			}
			got = evaluateInjection(injectionTestJSON(t, map[string]string{"text": tc.value}), false, nil)
			if want := (injectionResult{checked: true}); got != want {
				t.Fatalf("JSON 오탐: %+v", got)
			}
		})
	}
}

func TestEvaluateInjectionAllowHTML(t *testing.T) {
	// 하위 위치까지 허용해도 최상위 직접 문자열 속성이 아니면 면제하지 않아야 한다.
	allow := func(pointer string) bool { return pointer == "/a~1b" || strings.HasPrefix(pointer, "/a~1b/") }
	for _, tc := range []struct {
		name     string
		document any
		want     injectionResult
	}{
		{"허용한 직접 필드", map[string]any{"a/b": injectionTestXSS},
			injectionResult{checked: true}},
		{"허용한 직접 필드의 SQLi", map[string]any{"a/b": injectionTestSQLi},
			injectionResult{checked: true, sqli: true, status: http.StatusForbidden}},
		{"다른 직접 필드", map[string]any{"a/b": "x", "c": injectionTestXSS},
			injectionResult{checked: true, xss: true, html: true, status: http.StatusForbidden}},
		{"허용한 필드의 중첩", map[string]any{"a/b": map[string]any{"a/b": injectionTestXSS}},
			injectionResult{checked: true, xss: true, html: true, status: http.StatusForbidden}},
		{"다른 필드 아래의 같은 이름", map[string]any{"post": map[string]any{"a/b": injectionTestXSS}},
			injectionResult{checked: true, xss: true, html: true, status: http.StatusForbidden}},
		{"허용한 필드의 배열값", map[string]any{"a/b": []string{injectionTestHTML}},
			injectionResult{checked: true, html: true, status: http.StatusForbidden}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := evaluateInjection(injectionTestJSON(t, tc.document), false, allow); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// 위치가 없는 문자열은 allowHTML이 무엇을 돌려주든 면제하지 않는다.
func TestEvaluateInjectionAllowHTMLNeedsPointer(t *testing.T) {
	allow := func(string) bool { return true }
	for name, r := range map[string]*http.Request{
		"쿼리":      injectionTestQuery(injectionTestXSS),
		"JSON 이름": injectionTestJSON(t, map[string]string{injectionTestXSS: "x"}),
	} {
		t.Run(name, func(t *testing.T) {
			if got := evaluateInjection(r, false, allow); !got.xss || !got.html || got.status != http.StatusForbidden {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestEvaluateInjectionParseError(t *testing.T) {
	broken := injectionTestQuery(injectionTestXSS)
	broken.URL.RawQuery += "&a=%zz"
	for name, r := range map[string]*http.Request{
		"잘못된 JSON":     injectionTestBody(`{"a":`),
		"위협이 있는 JSON":  injectionTestBody(`{"a":"<b>x</b>"`),
		"위협이 있는 쿼리 오류": broken,
	} {
		t.Run(name, func(t *testing.T) {
			if got := evaluateInjection(r, false, nil); !got.failed || got.status != http.StatusBadRequest {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestEvaluateInjectionPanic(t *testing.T) {
	r := injectionTestJSON(t, map[string]string{"text": injectionTestSQLi})
	called := false
	got := evaluateInjection(r, false, func(pointer string) bool {
		called = pointer == "/text"
		panic("synthetic")
	})
	if !called {
		t.Fatal("직접 필드의 callback이 실행되지 않음")
	}
	if want := (injectionResult{failed: true, status: http.StatusServiceUnavailable}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestInjectionHolds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		score  float64
		detail any
		want   bool
		err    error
	}{
		{"성립", 1, nil, true, nil},
		{"불성립", 0, nil, false, nil},
		{"정책 오류", 1, errors.New("synthetic-cause"), false, errPolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(tm.Context, tm.Backing) (float64, any) { return tc.score, tc.detail }
			if got, err := injectionHolds(check, tm.NewContext()); got != tc.want || err != tc.err {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
}

func BenchmarkEvaluateInjection(b *testing.B) {
	// 본문 전체가 통문 한도보다 정확히 1바이트 작도록 채운다.
	const sentence = "내일 오전 회의 자료를 확인해 주세요 "
	size := inspectTongmunLimit - 1 - len(`{"text":""}`)
	message := strings.Repeat(sentence, size/len(sentence)) + strings.Repeat(" ", size%len(sentence))

	for _, bc := range []struct {
		name     string
		path     string
		document any
		tongmun  bool
		want     int
	}{
		{"Small", "/", []string{"내일 오전 회의 자료를 확인해 주세요"}, false, 0},
		{"Text32KiB", "/", []string{strings.Repeat("word ", 32<<10/5)}, false, 0},
		{"Threat", "/", []string{injectionTestXSS}, false, http.StatusForbidden},
		{"TongmunMessageUnder1MiB", "/v1/messages", map[string]string{"text": message}, true, 0},
	} {
		b.Run(bc.name, func(b *testing.B) {
			r := injectionTestJSON(b, bc.document)
			r.URL.Path = bc.path
			body, err := io.ReadAll(r.Body)
			if err != nil {
				b.Fatal(err)
			}
			text := string(body)
			b.SetBytes(int64(len(text)))
			b.ReportAllocs()
			for b.Loop() {
				r.Body = io.NopCloser(strings.NewReader(text))
				if got := evaluateInjection(r, bc.tongmun, nil); !got.checked || got.status != bc.want {
					b.Fatalf("checked = %t, status = %d", got.checked, got.status)
				}
			}
		})
	}
}
