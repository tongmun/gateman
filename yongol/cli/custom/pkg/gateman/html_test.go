package gateman

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHasHTML(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        bool
	}{
		{"빈 값", "", false},
		{"한국어", "안녕하세요. 회의는 3시입니다.\n감사합니다.", false},
		{"문자 참조", "&lt;b&gt; &amp;", false},
		{"띄어 쓴 숫자 비교", "1 < 2", false},
		{"띄어 쓴 비교", "a < b", false},
		{"붙여 쓴 비교", "a<b", false},
		{"붙여 쓴 숫자 비교", "1<2", false},
		{"숫자와 이름 비교", "0<x", false},
		{"큰 쪽 비교", "a > b, 2>1", false},
		{"이상과 이하", "a<=b, b>=a", false},
		{"이어진 비교", "a<b && c<d", false},
		{"비교와 등호 연산자", "a<b && c==d && e!=f && g<=h && i===j", false},
		{"괄호와 첨자", "f(x)<y", false},
		{"배열 비교", "a[0]<b", false},
		{"긴 이름 비교", "width<height", false},
		{"비교 뒤의 한국어", "a<b이면 줄인다", false},
		{"한국어 항", "가격<한도", false},
		{"한국어와 영문 비교", "가격<limit", false},
		{"화살표와 하트", "a <- b -> c <3", false},
		{"끝의 부등호", "a <", false},
		{"연속 부등호", "1 << 2 <<< 3", false},

		{"태그", "<b>", true},
		{"글 안의 태그", "안녕 <b>굵게</b>", true},
		{"글자에 붙은 태그", "a<b>c", true},
		{"비교처럼 보이는 태그", "a<b && c>d", true},
		{"대문자 태그", "<ScRiPt>", true},
		{"사용자 정의 태그", "<x-synthetic>", true},
		{"속성이 있는 태그", `<a title="1 > 0">`, true},
		{"빈 요소", "<br/>", true},
		{"줄이 나뉜 태그", "<img\nalt=x\n>", true},
		{"비교 뒤의 태그", "1 < 2 <i>", true},
		{"닫는 태그", "a</b>", true},
		{"이름 없는 닫는 태그", "a</>", true},
		{"주석", "a<!-- b -->", true},
		{"끝나지 않은 주석", "a<!-- b", true},
		{"doctype", "<!DOCTYPE html>", true},
		{"끝나지 않은 doctype", "<!doctype html", true},
		{"처리 명령", "<?xml version", true},

		{"끝나지 않은 태그", "<b", true},
		{"띄운 뒤 끝나지 않은 태그", "a <b", true},
		{"끝나지 않은 닫는 태그", "a</b", true},
		{"끝나지 않은 속성", "<img alt=x", true},
		{"글자에 붙은 끝나지 않은 속성", "a<b title=x", true},
		{"닫히지 않은 따옴표", `a<b title="x>y`, true},
		{"글자에 붙은 능동 요소", "a<script", true},
		{"한국어에 붙은 능동 요소", "안녕<SVG/x", true},

		{"또는으로 이어진 비교", "a<b || c == 3", false},
		{"붙여 이은 비교", "a<b&&c!==d", false},
		{"한국어 항을 이은 비교", "가격<limit && 수량<=한도", false},
		{"비교 뒤의 공백", "a<b \n", false},

		{"등호 둘인 속성", "a<b title==x", true},
		{"등호 셋인 속성", "a<b title===x", true},
		{"느낌표가 붙은 속성", "a<b title!=x", true},
		{"부등호가 붙은 속성", "a<b title<=x", true},
		{"띄어 쓴 등호 둘인 속성", "a<b title == x", true},
		{"줄을 바꾼 속성", "a<b\ntitle==x", true},
		{"빗금 뒤의 속성", "a<b/title==x", true},
		{"값 없는 속성", "a<b title", true},
		{"한국어 속성", "a<b 제목", true},
		{"논리 연산자 뒤의 대입", "a<b && title=x", true},
		{"논리 연산자 뒤의 이름", "a<b && title", true},
		{"논리 연산자 뒤의 따옴표", `a<b && c=="d"`, true},
		{"끝의 논리 연산자", "a<b &&", true},
		{"이어진 비교 뒤의 속성", "a<b && c==d title==x", true},
		{"한국어가 붙은 비교 뒤의 속성", "a<b이면 title==x", true},
		{"한국어가 붙은 비교 뒤의 한국어 대입", "a<b이면 제목=값", true},
		{"이어진 비교 뒤에 닫힌 태그", "a<b && c==d>", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasHTML(tc.value); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

const htmlSpec = `openapi: 3.1.0
info:
  title: Synthetic
  version: 1.0.0
paths:
  /posts:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                html:
                  type: string
                  contentMediaType: text/html
                  maxLength: 10
                a/b~c:
                  type: string
                  contentMediaType: text/html
                content:
                  type: string
                nested:
                  type: object
                  properties:
                    html:
                      type: string
          application/problem+json:
            schema:
              type: object
      responses:
        '201':
          description: Created
    put:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                html:
                  type: string
      responses:
        '200':
          description: OK
  /posts/{id}:
    post:
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: integer
      responses:
        '200':
          description: OK
`

func htmlContract(t *testing.T) *contract {
	t.Helper()
	c, err := compileContract([]byte(htmlSpec))
	if err != nil {
		t.Fatalf("합성 명세를 컴파일하지 못했다: %v", err)
	}
	return c
}

func TestPermittedHTMLPointer(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/posts?html=1", nil)
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	permitted := htmlContract(t).permittedHTML(r)
	if permitted == nil {
		t.Fatal("선언한 필드를 허용하지 않았다")
	}
	for pointer, want := range map[string]bool{
		"/html":        true,
		"/a~1b~0c":     true,
		"":             false,
		"/":            false,
		"html":         false,
		"/HTML":        false,
		"/html/":       false,
		"/html/0":      false,
		"/content":     false,
		"/nested/html": false,
		"/0/html":      false,
		"/a/b~c":       false,
		"/a~1b~c":      false,
		"/a~01b~0c":    false,
	} {
		if got := permitted(pointer); got != want {
			t.Errorf("%q: got %v, want %v", pointer, got, want)
		}
	}
}

func TestPermittedHTMLScope(t *testing.T) {
	c := htmlContract(t)
	for _, tc := range []struct {
		name, method, target string
		types                []string
		want                 bool
	}{
		{"일치", "POST", "/posts", []string{"application/json"}, true},
		{"매체 형식의 대문자", "POST", "/posts", []string{"Application/JSON"}, true},
		{"다른 메서드", "PUT", "/posts", []string{"application/json"}, false},
		{"없는 메서드", "PATCH", "/posts", []string{"application/json"}, false},
		{"다른 경로", "POST", "/posts/1", []string{"application/json"}, false},
		{"없는 경로", "POST", "/missing", []string{"application/json"}, false},
		{"끝의 빗금", "POST", "/posts/", []string{"application/json"}, false},
		{"JSON 계열", "POST", "/posts", []string{"application/problem+json"}, false},
		{"양식", "POST", "/posts", []string{"application/x-www-form-urlencoded"}, false},
		{"다른 문자 집합", "POST", "/posts", []string{"application/json; charset=euc-kr"}, false},
		{"매체 형식 없음", "POST", "/posts", nil, false},
		{"매체 형식 중복", "POST", "/posts", []string{"application/json", "application/json"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.target, nil)
			r.Header["Content-Type"] = tc.types
			if got := c.permittedHTML(r) != nil; got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	var missing *contract
	if missing.permittedHTML(httptest.NewRequest("POST", "/posts", nil)) != nil || c.permittedHTML(nil) != nil {
		t.Fatal("명세나 요청 없이 허용했다")
	}
}

// 선언을 빼고 컴파일해도 필드의 나머지 제약은 남아야 한다.
func TestPermittedHTMLKeepsSchema(t *testing.T) {
	c := htmlContract(t)
	for body, want := range map[string]contractIssue{
		`{"html":"<b>a</b>"}`:    contractOK,
		`{"html":1}`:             contractBody,
		`{"html":"01234567890"}`: contractBody,
	} {
		if got := c.inspect(contractRequest("POST", "/posts", body), []byte(body)); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// 정해진 자리와 값이 아닌 선언은 조용히 무시하지 않고 명세를 거절한다.
func TestPermittedHTMLCompileRejects(t *testing.T) {
	const (
		direct = "                  type: string\n                  contentMediaType: text/html\n                  maxLength: 10\n"
		nested = "                    html:\n                      type: string\n"
		other  = "          application/problem+json:\n            schema:\n              type: object\n"
	)
	for _, tc := range []struct {
		name, old, new string
		want           error
	}{
		{"3.0 명세", "openapi: 3.1.0", "openapi: 3.0.3", errContractVersion},
		{"다른 매체 형식", direct, strings.Replace(direct, "text/html", "text/plain", 1), errBodyContract},
		{"파라미터가 붙은 매체 형식", direct, strings.Replace(direct, "text/html", "text/html; charset=utf-8", 1), errBodyContract},
		{"자료형 없음", direct, strings.Replace(direct, "                  type: string\n", "", 1), errBodyContract},
		{"여러 자료형", direct, strings.Replace(direct, "type: string", "type: [string, 'null']", 1), errBodyContract},
		{"중첩 속성", nested, nested + "                      contentMediaType: text/html\n", errBodyContract},
		{"JSON 계열 본문", other, other + "              properties:\n                html:\n" + direct, errBodyContract},
		{"조합 안의 속성", "              properties:\n                html:\n" + direct,
			"              allOf:\n                - properties:\n                    html: {type: string, contentMediaType: text/html}\n              properties:\n",
			errBodyContract},
		{"외부 참조", direct, "                  $ref: 'https://example.invalid/schema.yaml'\n", errContractDocument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := strings.Replace(htmlSpec, tc.old, tc.new, 1)
			if spec == htmlSpec {
				t.Fatal("시험 명세가 바뀌지 않았다")
			}
			if c, err := compileContract([]byte(spec)); c != nil || err != tc.want {
				t.Fatalf("오류 범주가 다르다. 기대 = %v", tc.want)
			}
		})
	}
}
