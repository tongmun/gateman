package gateman

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

const (
	inspectFormType = "application/x-www-form-urlencoded"
	inspectJSONType = "application/json"
	inspectTextType = "text/plain"
	inspectFileType = "application/octet-stream"
	inspectFilePath = "/v1/files/content"
)

// inspectSource는 읽은 바이트와 읽기, 닫기 횟수를 세는 합성 본문이다.
type inspectSource struct {
	io.Reader
	bytes, reads, closes int
}

func (s *inspectSource) Read(p []byte) (int, error) {
	n, err := s.Reader.Read(p)
	s.reads++
	s.bytes += n
	return n, err
}

func (s *inspectSource) Close() error {
	s.closes++
	return nil
}

func inspectRequest(media, body string) (*http.Request, *inspectSource) {
	return inspectRequestTo(http.MethodPost, "/", media, body)
}

func inspectRequestTo(method, target, media, body string) (*http.Request, *inspectSource) {
	source := &inspectSource{Reader: strings.NewReader(body)}
	r := httptest.NewRequest(method, "https://gate.example"+target, nil)
	r.Body, r.ContentLength = source, int64(len(body))
	if media != "" {
		r.Header.Set("Content-Type", media)
	}
	return r, source
}

// inspectCollect는 넘어온 문자열을 순서대로 모은다. pointer가 있으면 "pointer 값"으로 적는다.
func inspectCollect(r *http.Request, tongmun bool) (got []string, checked, skipped bool, status int) {
	checked, skipped, status = inspectFields(r, tongmun, func(value, pointer string) {
		if pointer != "" {
			value = pointer + " " + value
		}
		got = append(got, value)
	})
	return got, checked, skipped, status
}

// inspectRestored는 본문이 원문 그대로 남아 있고 닫기가 원래 본문에 한 번만 닿는지 본다.
func inspectRestored(t *testing.T, r *http.Request, source *inspectSource, want string) {
	t.Helper()
	if source.closes != 0 {
		t.Fatal("검사 중에 본문을 닫음")
	}
	if body, err := io.ReadAll(r.Body); err != nil || string(body) != want {
		t.Fatalf("복원한 본문이 다름: 길이 %d, 기대 %d, 오류 %v", len(body), len(want), err)
	}
	if err := r.Body.Close(); err != nil || source.closes != 1 {
		t.Fatalf("닫기 = %v, 횟수 %d", err, source.closes)
	}
}

func TestInspectFieldsQuery(t *testing.T) {
	for _, tc := range []struct {
		name, query string
		want        []string
		status      int
	}{
		{"없음", "", nil, 0},
		{"중복 이름과 값", "a=1&a=2&a=1", []string{"a", "1", "a", "2", "a", "1"}, 0},
		{"이름과 값 디코딩", "%3Cb%3E=x+y%26z", []string{"<b>", "x y&z"}, 0},
		{"한 번만 디코딩", "a=%253Cb%253E", []string{"a", "%3Cb%3E"}, 0},
		{"값 없는 이름과 빈 항목", "&a&&b=&", []string{"a", "", "b", ""}, 0},
		{"값 안의 등호와 세미콜론", "a=b=c;d=e", []string{"a", "b=c;d=e"}, 0},
		{"한글", "%EC%9D%B4%EB%A6%84=값", []string{"이름", "값"}, 0},
		{"오류 뒤의 항목도 검사", "a=%zz&%=b&c=%3Cb%3E", []string{"a", "b", "c", "<b>"}, http.StatusBadRequest},
		{"UTF-8이 아닌 값도 검사", "a=%FF&b=c", []string{"a", "\xff", "b", "c"}, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "https://gate.example/", nil)
			r.URL.RawQuery = tc.query
			got, checked, skipped, status := inspectCollect(r, false)
			if !slices.Equal(got, tc.want) || checked || skipped || status != tc.status {
				t.Fatalf("got %q, %v, %v, %d", got, checked, skipped, status)
			}
			if r.URL.RawQuery != tc.query {
				t.Fatalf("쿼리 원문이 바뀜: %q", r.URL.RawQuery)
			}
		})
	}
}

func TestInspectFieldsBody(t *testing.T) {
	const document = " {\"a\":\"\\u003cb\\u003e\",\"b/~\":\"%2F\",\"\":\"e\",\"o\":{\"a\":\"y\"}," +
		"\"l\":[\"x\",{\"a\":\"z\"}],\"n\":1e999,\"z\":null,\"t\":true,\"last\":\"w\"}\n"
	for _, tc := range []struct {
		name, media, body string
		want              []string
	}{
		{"양식", inspectFormType, "a=1&a=%3Cb%3E&c+d=%252F", []string{"a", "1", "a", "<b>", "c d", "%2F"}},
		{"양식 charset", inspectFormType + "; charset=UTF-8", "a=1", []string{"a", "1"}},
		{"JSON은 최상위 직접 문자열만 pointer", "Application/JSON; charset=utf-8", document, []string{
			"a", "/a <b>", "b/~", "/b~1~0 %2F", "", "/ e", "o", "a", "y",
			"l", "x", "a", "z", "n", "z", "t", "last", "/last w"}},
		{"JSON 계열은 pointer 없음", "application/problem+json", document, []string{
			"a", "<b>", "b/~", "%2F", "", "e", "o", "a", "y",
			"l", "x", "a", "z", "n", "z", "t", "last", "w"}},
		{"JSON 최상위 배열", inspectJSONType, `["x",{"a":"y"}]`, []string{"x", "a", "y"}},
		{"JSON 문자열 하나", inspectJSONType, `"글"`, []string{"글"}},
		{"JSON 숫자 하나", inspectJSONType, `1`, nil},
		{"다른 객체의 같은 이름", inspectJSONType, `[{"a":1},{"a":{"a":2}}]`, []string{"a", "a", "a"}},
		{"텍스트", inspectTextType, "a=%3C\n글", []string{"a=%3C\n글"}},
	} {
		for _, length := range []int64{int64(len(tc.body)), -1} {
			t.Run(fmt.Sprintf("%s/길이 %d", tc.name, length), func(t *testing.T) {
				r, source := inspectRequest(tc.media, tc.body)
				r.ContentLength = length
				r.Header.Set("Content-Encoding", "identity")
				r.Header.Set("Authorization", "synthetic-authorization")
				r.Header.Set("Cookie", "synthetic=cookie")
				r.Header.Set("X-Synthetic", "synthetic-header")
				header := r.Header.Clone()
				got, checked, skipped, status := inspectCollect(r, false)
				if !slices.Equal(got, tc.want) || !checked || skipped || status != 0 {
					t.Fatalf("got %q, %v, %v, %d", got, checked, skipped, status)
				}
				if !reflect.DeepEqual(r.Header, header) || r.ContentLength != length {
					t.Fatal("헤더나 길이가 바뀜")
				}
				inspectRestored(t, r, source, tc.body)
			})
		}
	}
}

func TestInspectFieldsLimit(t *testing.T) {
	const small, large = inspectBodyLimit, inspectTongmunLimit
	for _, tc := range []struct {
		name, target, media string
		tongmun             bool
		limit               int
	}{
		{"텍스트", "/", inspectTextType, false, small},
		{"통문이 아닌 JSON", "/v1/messages", inspectJSONType, false, small},
		{"통문 JSON", "/v1/messages", inspectJSONType, true, large},
		{"통문 JSON charset", "/v1/messages", inspectJSONType + "; charset=utf-8", true, large},
		{"통문 JSON 계열", "/v1/messages", "application/problem+json", true, small},
		{"통문 텍스트", "/v1/messages", inspectTextType, true, small},
		{"통문의 다른 경로", "/v10/messages", inspectJSONType, true, small},
		{"점 구간", "/v1/../messages", inspectJSONType, true, small},
		{"인코딩한 점 구간", "/v1/%2e%2e/messages", inspectJSONType, true, small},
		{"인코딩한 빗금", "/v1/a%2Fb", inspectJSONType, true, small},
		{"빈 구간", "/v1//messages", inspectJSONType, true, small},
	} {
		for _, over := range []int{0, 1} {
			for _, known := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/초과 %d/길이 명시 %v", tc.name, over, known), func(t *testing.T) {
					body := `"` + strings.Repeat("a", tc.limit+over-2) + `"`
					r, source := inspectRequestTo(http.MethodPost, tc.target, tc.media, body)
					if !known {
						r.ContentLength = -1
					}
					want := 0
					if over > 0 {
						want = http.StatusRequestEntityTooLarge
					}
					got, checked, skipped, status := inspectCollect(r, tc.tongmun)
					if checked != (over == 0) || skipped || status != want || len(got) != 1-over {
						t.Fatalf("got %d개, %v, %v, %d", len(got), checked, skipped, status)
					}
					if over > 0 && known && source.reads != 0 {
						t.Fatal("길이가 한도를 넘은 본문을 읽음")
					}
					if source.bytes > tc.limit+1 {
						t.Fatalf("한도보다 많이 읽음: %d", source.bytes)
					}
					inspectRestored(t, r, source, body)
				})
			}
		}
	}
}

// 길이를 모르는 본문은 뒤에 얼마가 남았든 한도보다 한 바이트만 더 읽는다.
func TestInspectFieldsUnknownLengthBound(t *testing.T) {
	for _, tc := range []struct {
		media         string
		bytes, status int
	}{
		{inspectTextType, inspectBodyLimit + 1, http.StatusRequestEntityTooLarge},
		{inspectFileType, 1, http.StatusUnsupportedMediaType},
	} {
		body := strings.Repeat("a", 3*inspectBodyLimit)
		r, source := inspectRequest(tc.media, body)
		r.ContentLength = -1
		_, checked, skipped, status := inspectCollect(r, false)
		if checked || skipped || status != tc.status || source.bytes != tc.bytes {
			t.Fatalf("%s: got %v, %v, %d, 읽은 바이트 %d", tc.media, checked, skipped, status, source.bytes)
		}
		inspectRestored(t, r, source, body)
	}
}

func TestInspectFieldsUnsupported(t *testing.T) {
	const body = `{"a":"b"}`
	for _, tc := range []struct {
		name, media string
		change      func(*http.Request)
	}{
		{"유형 없음", "", nil},
		{"여러 유형", inspectJSONType, func(r *http.Request) { r.Header.Add("Content-Type", inspectTextType) }},
		{"해석할 수 없는 유형", "application/json; charset", nil},
		{"multipart", "multipart/form-data; boundary=synthetic", nil},
		{"기타 유형", inspectFileType, nil},
		{"다른 문자 집합", "text/plain; charset=euc-kr", nil},
		{"압축", inspectJSONType, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
		{"압축 목록", inspectJSONType, func(r *http.Request) { r.Header.Set("Content-Encoding", "identity, br") }},
	} {
		for _, length := range []int64{int64(len(body)), -1} {
			t.Run(fmt.Sprintf("%s/길이 %d", tc.name, length), func(t *testing.T) {
				r, source := inspectRequest(tc.media, body)
				r.ContentLength = length
				r.URL.RawQuery = "q=%3Cb%3E"
				if tc.change != nil {
					tc.change(r)
				}
				got, checked, skipped, status := inspectCollect(r, true)
				if !slices.Equal(got, []string{"q", "<b>"}) || checked || skipped || status != http.StatusUnsupportedMediaType {
					t.Fatalf("got %q, %v, %v, %d", got, checked, skipped, status)
				}
				if length > 0 && source.reads != 0 {
					t.Fatal("지원하지 않는 본문을 읽음")
				}
				inspectRestored(t, r, source, body)
			})
		}
	}
}

func TestInspectFieldsFile(t *testing.T) {
	for _, size := range []int{1, inspectBodyLimit + 1, inspectTongmunLimit} {
		for query, want := range map[string]int{"q=%3Cb%3E": 0, "q=%3Cb%3E&%zz": http.StatusBadRequest} {
			r, source := inspectRequestTo(http.MethodPut, inspectFilePath, inspectFileType, strings.Repeat("a", size))
			r.URL.RawQuery = query
			r.Header.Set("Content-Encoding", "identity")
			got, checked, skipped, status := inspectCollect(r, true)
			if len(got) < 2 || got[0] != "q" || got[1] != "<b>" || checked || !skipped || status != want {
				t.Fatalf("크기 %d: got %q, %v, %v, %d", size, got, checked, skipped, status)
			}
			if source.reads != 0 || source.closes != 0 || r.Body != io.ReadCloser(source) {
				t.Fatal("파일 본문을 건드림")
			}
		}
	}
}

func TestInspectFieldsFileRejected(t *testing.T) {
	const unsupported, tooLarge = http.StatusUnsupportedMediaType, http.StatusRequestEntityTooLarge
	for _, tc := range []struct {
		name, method, target, media string
		size, status                int
		change                      func(*http.Request)
	}{
		{"한도 초과", http.MethodPut, inspectFilePath, inspectFileType, inspectTongmunLimit + 1, tooLarge, nil},
		{"POST", http.MethodPost, inspectFilePath, inspectFileType, 1, unsupported, nil},
		{"끝 빗금", http.MethodPut, inspectFilePath + "/", inspectFileType, 1, unsupported, nil},
		{"인코딩한 경로", http.MethodPut, "/v1/files/c%6Fntent", inspectFileType, 1, unsupported, nil},
		{"유형 파라미터", http.MethodPut, inspectFilePath, inspectFileType + "; a=b", 1, unsupported, nil},
		{"길이 미상", http.MethodPut, inspectFilePath, inspectFileType, 1, unsupported,
			func(r *http.Request) { r.ContentLength = -1 }},
		{"압축", http.MethodPut, inspectFilePath, inspectFileType, 1, unsupported,
			func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, source := inspectRequestTo(tc.method, tc.target, tc.media, strings.Repeat("a", tc.size))
			if tc.change != nil {
				tc.change(r)
			}
			if _, checked, skipped, status := inspectCollect(r, true); checked || skipped || status != tc.status {
				t.Fatalf("got %v, %v, %d", checked, skipped, status)
			}
			inspectRestored(t, r, source, strings.Repeat("a", tc.size))
		})
	}
	r, _ := inspectRequestTo(http.MethodPut, inspectFilePath, inspectFileType, "a")
	if _, checked, skipped, status := inspectCollect(r, false); checked || skipped || status != unsupported {
		t.Fatalf("통문이 아닌 모드: got %v, %v, %d", checked, skipped, status)
	}
}

func TestInspectFieldsNoBody(t *testing.T) {
	// HTTP/2 서버는 본문이 없어도 Body를 채우고 ContentLength만 0으로 둔다.
	empty, source := inspectRequest(inspectJSONType, "")
	missing, _ := inspectRequest(inspectJSONType, "")
	missing.Body = nil
	none, _ := inspectRequest(inspectJSONType, "")
	none.Body = http.NoBody
	unknown, _ := inspectRequest(inspectJSONType, "")
	unknown.ContentLength = -1
	untyped, _ := inspectRequest("", "")
	untyped.ContentLength = -1
	for i, r := range []*http.Request{empty, missing, none, unknown, untyped} {
		if got, checked, skipped, status := inspectCollect(r, true); got != nil || checked || skipped || status != 0 {
			t.Fatalf("%d: got %q, %v, %v, %d", i, got, checked, skipped, status)
		}
	}
	if source.reads != 0 {
		t.Fatal("없는 본문을 읽음")
	}
}

func inspectNested(depth int) string {
	return strings.Repeat("[", depth) + strings.Repeat("]", depth)
}

// inspectKeys는 서로 다른 이름이 count개인 객체를 만든다.
func inspectKeys(count int) string {
	var b strings.Builder
	for i := range count {
		fmt.Fprintf(&b, `,"%x":1`, i)
	}
	return "{" + strings.TrimPrefix(b.String(), ",") + "}"
}

func TestInspectFieldsJSONBounds(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"중첩 한도", inspectNested(inspectDepthLimit), 0},
		{"중첩 초과", inspectNested(inspectDepthLimit + 1), http.StatusBadRequest},
		{"이름 수 한도", inspectKeys(inspectKeyLimit), 0},
		{"이름 수 초과", inspectKeys(inspectKeyLimit + 1), http.StatusBadRequest},
		{"여러 객체의 이름 수 초과", "[" + inspectKeys(inspectKeyLimit) + `,{"a":1}]`, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, source := inspectRequestTo(http.MethodPost, "/v1/messages", inspectJSONType, tc.body)
			_, checked, skipped, status := inspectCollect(r, true)
			if checked != (tc.status == 0) || skipped || status != tc.status {
				t.Fatalf("got %v, %v, %d", checked, skipped, status)
			}
			inspectRestored(t, r, source, tc.body)
		})
	}
}

func TestInspectFieldsMalformed(t *testing.T) {
	for _, tc := range []struct{ name, media, body string }{
		{"양식 퍼센트", inspectFormType, "a=%zz"},
		{"양식 UTF-8", inspectFormType, "a=%FF"},
		{"텍스트 UTF-8", inspectTextType, "a\xff"},
		{"JSON UTF-8", inspectJSONType, "\"\xff\""},
		{"JSON BOM", inspectJSONType, "\ufeff{}"},
		{"JSON 공백뿐", inspectJSONType, " "},
		{"JSON 열린 객체", inspectJSONType, `{`},
		{"JSON 닫히지 않은 객체", inspectJSONType, `{"a":1`},
		{"JSON 닫히지 않은 배열", inspectJSONType, `[1`},
		{"JSON 닫히지 않은 문자열", inspectJSONType, `"a`},
		{"JSON 짝이 다른 괄호", inspectJSONType, `[1}`},
		{"JSON 배열 끝 쉼표", inspectJSONType, `[1,]`},
		{"JSON 객체 끝 쉼표", inspectJSONType, `{"a":1,}`},
		{"JSON 콜론 없음", inspectJSONType, `{"a" 1}`},
		{"JSON 문서 두 개", inspectJSONType, `{} {}`},
		{"JSON 꼬리 괄호", inspectJSONType, `{}]`},
		{"JSON 꼬리 글자", inspectJSONType, `1 x`},
		{"JSON 중복 이름", inspectJSONType, `{"a":"x","a":"y"}`},
		{"JSON 이스케이프한 중복 이름", inspectJSONType, `{"a":1,"\u0061":2}`},
		{"JSON 중첩 중복 이름", inspectJSONType, `{"o":[{"a":1,"b":{},"a":2}]}`},
		{"JSON 계열 중복 이름", "application/problem+json", `{"a":1,"a":2}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, source := inspectRequest(tc.media, tc.body)
			if _, checked, skipped, status := inspectCollect(r, false); checked || skipped || status != http.StatusBadRequest {
				t.Fatalf("got %v, %v, %d", checked, skipped, status)
			}
			inspectRestored(t, r, source, tc.body)
		})
	}
}

func TestInspectFieldsReadError(t *testing.T) {
	const part = `{"a":`
	cause := errors.New("synthetic-read-cause")
	for _, tc := range []struct {
		name   string
		length int64
		reader io.Reader
	}{
		{"짧은 본문", int64(len(part)) + 2, strings.NewReader(part)},
		{"읽기 실패", int64(len(part)) + 2, io.MultiReader(strings.NewReader(part), iotest.ErrReader(cause))},
		{"길이 미상 읽기 실패", -1, io.MultiReader(strings.NewReader(part), iotest.ErrReader(cause))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, source := inspectRequest(inspectJSONType, "")
			r.ContentLength, source.Reader = tc.length, tc.reader
			got, checked, skipped, status := inspectCollect(r, false)
			if got != nil || checked || skipped || status != http.StatusBadRequest {
				t.Fatalf("got %q, %v, %v, %d", got, checked, skipped, status)
			}
			body := make([]byte, len(part))
			if _, err := io.ReadFull(r.Body, body); err != nil || string(body) != part {
				t.Fatalf("읽은 바이트를 되돌리지 않음: %q, %v", body, err)
			}
			if source.closes != 0 {
				t.Fatal("검사 중에 본문을 닫음")
			}
		})
	}
}

// 쿼리가 잘못돼도 본문을 검사하고, 본문의 상태가 쿼리의 상태를 덮지 않는다.
func TestInspectFieldsQueryErrorKeepsBody(t *testing.T) {
	r, source := inspectRequest(inspectTextType, "글")
	r.URL.RawQuery = "%zz"
	got, checked, skipped, status := inspectCollect(r, false)
	if !slices.Equal(got, []string{"", "글"}) || !checked || skipped || status != http.StatusBadRequest {
		t.Fatalf("got %q, %v, %v, %d", got, checked, skipped, status)
	}
	inspectRestored(t, r, source, "글")

	r, _ = inspectRequest(inspectFileType, "a")
	r.URL.RawQuery = "%zz"
	if _, checked, skipped, status := inspectCollect(r, false); checked || skipped || status != http.StatusBadRequest {
		t.Fatalf("got %v, %v, %d", checked, skipped, status)
	}
}

// BenchmarkInspectFields는 -benchmem 없이도 요청당 할당량을 보고한다.
func BenchmarkInspectFields(b *testing.B) {
	fill := func(limit int, prefix, item, suffix string) string {
		return prefix + strings.Repeat(item, (limit-len(prefix)-len(suffix))/len(item)) + suffix
	}
	const small, large = inspectBodyLimit, inspectTongmunLimit
	for _, bc := range []struct {
		name, method, target, media, body string
		unknown                           bool
		status                            int
	}{
		{name: "NoBody"},
		{name: "FormSmall", media: inspectFormType, body: "name=synthetic&note=%3Cb%3E"},
		{name: "JSONSmall", media: inspectJSONType, body: `{"name":"synthetic","note":"\u003cb\u003e"}`},
		{name: "Text64KiB", media: inspectTextType, body: fill(small, "", "a", "")},
		{name: "Text64KiBUnknown", media: inspectTextType, body: fill(small, "", "a", ""), unknown: true},
		{name: "FormPairs64KiB", media: inspectFormType, body: fill(small, "", "a=%3C&", "")},
		{name: "JSONStrings64KiB", media: inspectJSONType, body: fill(small, "[", `"a",`, `"a"]`)},
		{name: "JSONNestedLimit", media: inspectJSONType, body: inspectNested(inspectDepthLimit)},
		{name: "JSONLongString1MiB", target: "/v1/messages", media: inspectJSONType, body: fill(large, `{"a":"`, "a", `"}`)},
		{name: "JSONStrings1MiB", target: "/v1/messages", media: inspectJSONType, body: fill(large, "[", `"a",`, `"a"]`)},
		{name: "JSONObjects1MiB", target: "/v1/messages", media: inspectJSONType, body: fill(large, "[", "{},", "{}]")},
		{name: "JSONKeysLimit", target: "/v1/messages", media: inspectJSONType, body: inspectKeys(inspectKeyLimit)},
		{name: "FileSkipped1MiB", method: http.MethodPut, target: inspectFilePath, media: inspectFileType, body: fill(large, "", "a", "")},
		{name: "OverLimit", media: inspectTextType, body: strings.Repeat("a", small+1), status: http.StatusRequestEntityTooLarge},
	} {
		b.Run(bc.name, func(b *testing.B) {
			method, target := bc.method, bc.target
			if method == "" {
				method = http.MethodPost
			}
			if target == "" {
				target = "/"
			}
			r, source := inspectRequestTo(method, target, bc.media, bc.body)
			if bc.unknown {
				r.ContentLength = -1
			}
			reader := strings.NewReader(bc.body)
			source.Reader = reader
			b.SetBytes(int64(len(bc.body)))
			b.ReportAllocs()
			for b.Loop() {
				reader.Reset(bc.body)
				r.Body = source
				if _, _, status := inspectFields(r, true, func(string, string) {}); status != bc.status {
					b.Fatal(status)
				}
			}
		})
	}
}
