package gateman

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

// 통문 모드의 명세 집행을 실제 serveProxy 경로로 시험한다. 원본은 루프백의 합성 서버다.
// 실패 메시지에는 사례 이름, 상태, 길이, 횟수만 남긴다.

// enforcementMarker는 거절한 요청에 넣는 합성 문구다. 응답, 집계, 로그에 남으면 안 된다.
const enforcementMarker = "secretmarker"

const enforcementSpec = `openapi: 3.1.0
info:
  title: Synthetic
  version: 1.0.0
paths:
  /v1/messages:
    post:
      requestBody:
        $ref: '#/components/requestBodies/Text'
      responses: {}
  /v1/hold:
    post:
      requestBody:
        $ref: '#/components/requestBodies/Text'
      responses: {}
  /v1/free:
    post:
      requestBody:
        $ref: '#/components/requestBodies/Text'
      responses: {}
  /v1/records/{id}:
    put:
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: integer
            minimum: 1
        - name: mode
          in: query
          schema:
            type: string
            enum: [full, brief]
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [text]
              additionalProperties: false
              properties:
                text:
                  type: string
                count:
                  type: integer
      responses: {}
  /v1/form:
    post:
      requestBody:
        required: true
        content:
          application/x-www-form-urlencoded:
            schema:
              type: object
              required: [name]
              additionalProperties: false
              properties:
                name:
                  type: string
                count:
                  type: integer
      responses: {}
  /v1/text:
    post:
      requestBody:
        required: true
        content:
          text/plain:
            schema:
              type: string
              maxLength: 16
      responses: {}
  /v1/login:
    get:
      parameters:
        - name: code
          in: query
          required: true
          schema:
            type: string
        - name: state
          in: query
          required: true
          schema:
            type: string
      responses: {}
  /v1/login/start:
    get:
      responses: {}
  /v1/files/content:
    put:
      parameters:
        - name: file
          in: query
          required: true
          schema:
            type: string
        - name: offset
          in: query
          required: true
          schema:
            type: integer
            minimum: 0
      responses: {}
components:
  requestBodies:
    Text:
      required: true
      content:
        application/json:
          schema:
            type: object
            required: [text]
            properties:
              text:
                type: string
x-yongol-observe:
  - {method: GET, path: /, kind: http, auth: session}
  - {method: GET, path: /front, kind: http, auth: session}
  - {method: POST, path: /api/tongmun/session, kind: http, auth: bearer}
  - {method: GET, path: /ws, kind: wss, auth: bearer}
  - {method: GET, path: /ws/tongmun, kind: wss, auth: session}
`

const (
	enforcementJSON = "application/json"
	enforcementForm = "application/x-www-form-urlencoded"
	enforcementText = "text/plain"
	enforcementFile = "application/octet-stream"

	enforcementFileTarget = "/v1/files/content?file=synthetic&offset=0"
)

func enforcementContract(t *testing.T) *contract {
	t.Helper()
	c, err := compileContract([]byte(enforcementSpec))
	if err != nil {
		t.Fatalf("집행 시험 명세를 컴파일하지 못했다: %v", err)
	}
	return c
}

type enforcementCase struct {
	name, method, target string
	media, body          string
	change               func(*http.Request)
	status               int
	issue                contractIssue
}

func (c enforcementCase) send(h http.Handler) *httptest.ResponseRecorder {
	var body io.Reader
	if c.body != "" {
		body = strings.NewReader(c.body)
	}
	r := httptest.NewRequest(c.method, c.target, body)
	r.Host = proxyTestHost
	if c.media != "" {
		r.Header.Set("Content-Type", c.media)
	}
	if c.change != nil {
		c.change(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// enforcementBrowser와 enforcementKey는 요청을 각 클라이언트의 정상 WebSocket 핸드셰이크로 바꾼다.
func enforcementBrowser(r *http.Request) {
	r.Header = browserTestRequest(http.MethodGet, "/").Header
}

func enforcementKey(r *http.Request) {
	r.Header = tongctlTestRequest(http.MethodGet, "/", tongctlTestScheme+tongctlTestKey(0)).Header
}

func enforcementUnknownLength(r *http.Request) { r.ContentLength = -1 }

// enforcementOrigin은 받은 메서드, 경로, 본문을 그대로 되돌려 주고 도달 수를 센다.
func enforcementOrigin(reached *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set(injectionProxyURI, r.Method+" "+r.RequestURI)
		w.WriteHeader(http.StatusCreated)
		w.Write(body)
	}
}

// wantDenials는 issue 하나만 거절로 집계됐는지 본다. contractOK면 거절이 없어야 한다.
func wantDenials(t *testing.T, e *entryObserver, issue contractIssue) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	var want denialTotals
	if issue != contractOK {
		i := slices.Index(denialReasons[:], issue)
		if i < 0 {
			t.Fatal("고정 범주에 없는 기대값")
		}
		want[i] = 1
	}
	if e.denials != want {
		t.Errorf("거절 집계 = %v, want %v", e.denials, want)
	}
}

func TestEnforcementForwardsDeclared(t *testing.T) {
	c := enforcementContract(t)
	for _, tc := range []enforcementCase{
		{name: "정적 경로", method: "GET", target: "/"},
		{name: "본문 없는 POST", method: "POST", target: "/api/tongmun/session"},
		{name: "JSON 원문", method: "POST", target: "/v1/messages", media: enforcementJSON, body: "{ \"text\" :\t\"\\u0052&D\" }\n"},
		{name: "JSON charset", method: "POST", target: "/v1/messages", media: enforcementJSON + "; charset=utf-8", body: `{"text":"word"}`},
		{name: "길이를 모르는 JSON", method: "POST", target: "/v1/messages", media: enforcementJSON, body: `{"text":"word"}`,
			change: enforcementUnknownLength},
		{name: "금지하지 않은 추가 속성", method: "POST", target: "/v1/messages", media: enforcementJSON, body: `{"text":"a","other":1}`},
		{name: "path와 query", method: "PUT", target: "/v1/records/7?mode=brief", media: enforcementJSON, body: `{"text":"a","count":2}`},
		{name: "선택 query 생략", method: "PUT", target: "/v1/records/7", media: enforcementJSON, body: `{"text":"a"}`},
		{name: "폼 원문", method: "POST", target: "/v1/form", media: enforcementForm, body: "count=3&name=R%26D"},
		{name: "텍스트 원문", method: "POST", target: "/v1/text", media: enforcementText, body: "word word\n"},
		{name: "로그인 query", method: "GET", target: "/v1/login?state=synthetic&code=synthe%74ic"},
		{name: "파일", method: "PUT", target: enforcementFileTarget, media: enforcementFile, body: "\x00\xffsynthetic"},
		{name: "파일 크기 상한", method: "PUT", target: enforcementFileTarget, media: enforcementFile,
			body: strings.Repeat("a", inspectTongmunLimit)},
		{name: "tongctl WSS", method: "GET", target: "/ws", change: enforcementKey},
		{name: "브라우저 WSS", method: "GET", target: "/ws/tongmun", change: enforcementBrowser},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reached atomic.Int32
			h, e := injectionProxyHandler(t, serveModeTongmun, c, enforcementOrigin(&reached))
			w := tc.send(h)
			if w.Code != http.StatusCreated || reached.Load() != 1 {
				t.Fatalf("상태 %d, 원본 도달 %d", w.Code, reached.Load())
			}
			if w.Header().Get(injectionProxyURI) != tc.method+" "+tc.target || w.Body.String() != tc.body {
				t.Errorf("원본이 받은 메서드, 경로, 쿼리 또는 본문이 다름: 본문 %d바이트, want %d", w.Body.Len(), len(tc.body))
			}
			wantDenials(t, e, contractOK)
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.observed != 1 || e.injection.inspected != 1 || e.injection.blocked != 0 {
				t.Errorf("관찰 %d, 검사 집계 = %+v", e.observed, e.injection)
			}
		})
	}
}

func TestEnforcementRefusesUndeclared(t *testing.T) {
	const (
		missing = http.StatusNotFound
		method  = http.StatusMethodNotAllowed
		media   = http.StatusUnsupportedMediaType
		bad     = http.StatusBadRequest
		mark    = enforcementMarker
	)
	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)

	c := enforcementContract(t)
	for _, tc := range []enforcementCase{
		{name: "미등록 경로", method: "GET", target: "/" + mark, status: missing, issue: contractRoute},
		{name: "선언하지 않은 끝 빗금", method: "GET", target: "/front/", status: missing, issue: contractRoute},
		{name: "정적 경로의 퍼센트 표기", method: "GET", target: "/%66ront", status: missing, issue: contractRoute},
		{name: "미등록 WSS 서비스", method: "GET", target: "/ws/" + mark, change: enforcementBrowser, status: missing, issue: contractRoute},

		{name: "선언하지 않은 HEAD", method: "HEAD", target: "/", status: method, issue: contractMethod},
		{name: "선언하지 않은 DELETE", method: "DELETE", target: "/v1/messages", status: method, issue: contractMethod},
		{name: "/ws의 POST", method: "POST", target: "/ws", status: method, issue: contractMethod},
		{name: "파일 경로의 GET", method: "GET", target: enforcementFileTarget, status: method, issue: contractMethod},

		{name: "일반 GET /ws", method: "GET", target: "/ws", status: bad, issue: contractHeader},
		{name: "일반 GET /ws/{service}", method: "GET", target: "/ws/tongmun", status: bad, issue: contractHeader},
		{name: "WSS의 추가 query", method: "GET", target: "/ws/tongmun?extra=" + mark, change: enforcementBrowser, status: bad, issue: contractExtra},

		{name: "JSON 경로의 텍스트", method: "POST", target: "/v1/messages", media: enforcementText, body: mark, status: media, issue: contractMedia},
		{name: "폼 경로의 JSON", method: "POST", target: "/v1/form", media: enforcementJSON, body: `{"name":"` + mark + `"}`, status: media, issue: contractMedia},
		{name: "텍스트 경로의 폼", method: "POST", target: "/v1/text", media: enforcementForm, body: "name=" + mark, status: media, issue: contractMedia},

		{name: "path 범위", method: "PUT", target: "/v1/records/0", media: enforcementJSON, body: `{"text":"` + mark + `"}`, status: bad, issue: contractPath},
		{name: "query 값", method: "PUT", target: "/v1/records/7?mode=" + mark, media: enforcementJSON, body: `{"text":"a"}`, status: bad, issue: contractQuery},
		{name: "query 중복", method: "PUT", target: "/v1/records/7?mode=full&mode=brief", media: enforcementJSON, body: `{"text":"a"}`, status: bad, issue: contractAmbiguous},
		{name: "추가 query", method: "GET", target: "/?extra=" + mark, status: bad, issue: contractExtra},

		{name: "필수 본문 없음", method: "POST", target: "/v1/messages", media: enforcementJSON, status: bad, issue: contractBody},
		{name: "필수 필드 누락", method: "POST", target: "/v1/messages", media: enforcementJSON, body: `{"other":"` + mark + `"}`, status: bad, issue: contractBody},
		{name: "필드 자료형", method: "POST", target: "/v1/messages", media: enforcementJSON, body: `{"text":["` + mark + `"]}`, status: bad, issue: contractBody},
		{name: "금지한 추가 필드", method: "PUT", target: "/v1/records/7", media: enforcementJSON, body: `{"text":"a","other":"` + mark + `"}`, status: bad, issue: contractBody},
		{name: "지원하지 않는 수", method: "PUT", target: "/v1/records/7", media: enforcementJSON, body: `{"text":"` + mark + `","count":3e1000}`, status: bad, issue: contractUnsupported},
		{name: "명세 없는 GET 본문", method: "GET", target: "/", media: enforcementJSON, body: `{"text":"` + mark + `"}`, status: bad, issue: contractExtra},
		{name: "명세 없는 POST 본문", method: "POST", target: "/api/tongmun/session", media: enforcementJSON, body: `{"text":"` + mark + `"}`, status: bad, issue: contractExtra},

		{name: "폼 필수 필드 누락", method: "POST", target: "/v1/form", media: enforcementForm, body: "count=3", status: bad, issue: contractBody},
		{name: "폼 추가 필드", method: "POST", target: "/v1/form", media: enforcementForm, body: "name=a&other=" + mark, status: bad, issue: contractBody},
		{name: "폼 필드 자료형", method: "POST", target: "/v1/form", media: enforcementForm, body: "name=a&count=" + mark, status: bad, issue: contractBody},
		{name: "폼 필드 중복", method: "POST", target: "/v1/form", media: enforcementForm, body: "name=a&name=" + mark, status: bad, issue: contractAmbiguous},
		{name: "텍스트 길이", method: "POST", target: "/v1/text", media: enforcementText, body: mark + mark, status: bad, issue: contractBody},

		{name: "로그인 state 누락", method: "GET", target: "/v1/login?code=" + mark, status: bad, issue: contractQuery},
		{name: "로그인 code 중복", method: "GET", target: "/v1/login?code=a&state=a&code=" + mark, status: bad, issue: contractAmbiguous},
		{name: "로그인 추가 query", method: "GET", target: "/v1/login?code=a&state=a&extra=" + mark, status: bad, issue: contractExtra},
		{name: "로그인 query를 선언하지 않은 경로", method: "GET", target: "/v1/login/start?code=" + mark + "&state=" + mark, status: bad, issue: contractExtra},

		{name: "파일 query 없음", method: "PUT", target: "/v1/files/content", media: enforcementFile, body: mark, status: bad, issue: contractQuery},
		{name: "파일 offset 누락", method: "PUT", target: "/v1/files/content?file=" + mark, media: enforcementFile, body: mark, status: bad, issue: contractQuery},
		{name: "파일 offset 범위", method: "PUT", target: "/v1/files/content?file=synthetic&offset=-1", media: enforcementFile, body: mark, status: bad, issue: contractQuery},
		{name: "파일 추가 query", method: "PUT", target: enforcementFileTarget + "&extra=" + mark, media: enforcementFile, body: mark, status: bad, issue: contractExtra},
		{name: "파일 offset 중복", method: "PUT", target: enforcementFileTarget + "&offset=1", media: enforcementFile, body: mark, status: bad, issue: contractAmbiguous},
		{name: "빈 파일", method: "PUT", target: enforcementFileTarget, media: enforcementFile, status: bad, issue: contractBody},
		{name: "파일 경로의 JSON", method: "PUT", target: enforcementFileTarget, media: enforcementJSON, body: `{"text":"` + mark + `"}`, status: bad, issue: contractExtra},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reached atomic.Int32
			h, e := injectionProxyHandler(t, serveModeTongmun, c, enforcementOrigin(&reached))
			w := tc.send(h)
			if w.Code != tc.status || w.Body.Len() != 0 || reached.Load() != 0 {
				t.Errorf("상태 %d, 본문 %d바이트, 원본 도달 %d, want %d, 0, 0", w.Code, w.Body.Len(), reached.Load(), tc.status)
			}
			wantDenials(t, e, tc.issue)
			var totals bytes.Buffer
			e.writeTotals(&totals)
			if strings.Contains(totals.String()+fmt.Sprint(w.Header()), enforcementMarker) {
				t.Error("집계나 응답 헤더에 요청 내용이 남음")
			}
			e.mu.Lock()
			defer e.mu.Unlock()
			// 계약 거절은 입력 검사를 통과한 뒤의 일이고, 전달한 요청으로 세지 않는다.
			if e.observed != 0 || e.injection.inspected != 1 || e.injection.blocked != 0 {
				t.Errorf("관찰 %d, 검사 집계 = %+v", e.observed, e.injection)
			}
		})
	}
	if logs.Len() != 0 {
		t.Errorf("표준 로그에 %d바이트가 남음", logs.Len())
	}
}

// 입력 검사가 먼저다. 명세에도 어긋나는 요청은 검사 상태로 거절하고 계약 거절로 다시 세지 않는다.
func TestEnforcementFollowsInspection(t *testing.T) {
	c := enforcementContract(t)
	for _, tc := range []enforcementCase{
		{name: "미등록 경로의 위협", method: "GET", target: "/missing?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", status: http.StatusForbidden},
		{name: "금지한 필드의 위협", method: "PUT", target: "/v1/records/7", media: enforcementJSON,
			body: `{"text":"a","other":"` + injectionTestSQLi + `"}`, status: http.StatusForbidden},
		{name: "미등록 경로의 깨진 JSON", method: "POST", target: "/missing", media: enforcementJSON, body: `{"text":`, status: http.StatusBadRequest},
		{name: "JSON 중복 키", method: "POST", target: "/v1/messages", media: enforcementJSON, body: `{"text":"a","text":"b"}`, status: http.StatusBadRequest},
		{name: "길이를 모르는 파일", method: "PUT", target: enforcementFileTarget, media: enforcementFile, body: "synthetic",
			change: enforcementUnknownLength, status: http.StatusUnsupportedMediaType},
		{name: "파일 크기 초과", method: "PUT", target: enforcementFileTarget, media: enforcementFile,
			body: strings.Repeat("a", inspectTongmunLimit+1), status: http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reached atomic.Int32
			h, e := injectionProxyHandler(t, serveModeTongmun, c, enforcementOrigin(&reached))
			if w := tc.send(h); w.Code != tc.status || reached.Load() != 0 {
				t.Errorf("상태 %d, 원본 도달 %d, want %d, 0", w.Code, reached.Load(), tc.status)
			}
			wantDenials(t, e, contractOK)
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.observed != 0 || e.injection.inspected != 1 || e.injection.blocked != 1 {
				t.Errorf("관찰 %d, 검사 집계 = %+v", e.observed, e.injection)
			}
		})
	}
}

// 컴파일한 계약에는 없는 상태다. 대조 중 panic이 나면 넘기지 않고 503으로 답해야 한다.
func TestEnforcementInternalError(t *testing.T) {
	broken := &contract{routes: []contractPathItem{{
		segments:   []contractSegment{{literal: "broken"}},
		static:     true,
		operations: map[string]contractOperation{http.MethodPost: {}},
	}}}
	var reached atomic.Int32
	h, _ := injectionProxyHandler(t, serveModeTongmun, broken, enforcementOrigin(&reached))
	w := enforcementCase{method: http.MethodPost, target: "/broken"}.send(h)
	if w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 || reached.Load() != 0 {
		t.Errorf("상태 %d, 본문 %d바이트, 원본 도달 %d", w.Code, w.Body.Len(), reached.Load())
	}
}

// 독립 웹사이트는 같은 위반을 관찰만 하고 그대로 넘긴다.
func TestEnforcementLeavesWebsite(t *testing.T) {
	var reached atomic.Int32
	h, e := injectionProxyHandler(t, serveModeWebsite, enforcementContract(t), enforcementOrigin(&reached))
	cases := []enforcementCase{
		{name: "미등록 경로", method: "GET", target: "/missing"},
		{name: "선언하지 않은 메서드", method: "DELETE", target: "/v1/messages"},
		{name: "추가 query", method: "GET", target: "/?extra=1"},
		{name: "일반 GET /ws", method: "GET", target: "/ws"},
		{name: "금지한 추가 필드", method: "PUT", target: "/v1/records/7", media: enforcementJSON, body: `{"text":"a","other":1}`},
		{name: "다른 매체 형식", method: "POST", target: "/v1/messages", media: enforcementText, body: "word"},
	}
	for _, tc := range cases {
		w := tc.send(h)
		if w.Code != http.StatusCreated || w.Header().Get(injectionProxyURI) != tc.method+" "+tc.target || w.Body.String() != tc.body {
			t.Errorf("%s: 전달이 바뀜: 상태 %d, 본문 %d바이트", tc.name, w.Code, w.Body.Len())
		}
	}
	if got := int(reached.Load()); got != len(cases) {
		t.Errorf("원본 도달 %d, want %d", got, len(cases))
	}
	wantDenials(t, e, contractOK)
	// 관찰은 본문을 보지 않으므로 마지막 두 요청은 이상이 아니다.
	wantEntry(t, e, map[contractIssue]uint64{
		contractRoute: 1, contractMethod: 1, contractExtra: 1, contractHeader: 1, contractOK: 2,
	}, 4, 0)
}

// 계약 위반과 HTML은 IP 위반으로 올리지 않고, 확정한 XSS와 SQLi만 올린다.
func TestEnforcementDoesNotPromoteIP(t *testing.T) {
	var reached atomic.Int32
	h, e := injectionProxyHandler(t, serveModeTongmun, enforcementContract(t), enforcementOrigin(&reached))
	fake := &ipGuardTestFake{changed: true}
	e.guard = fake.guard()
	e.guard.violation = ipViolation

	for _, tc := range []struct {
		enforcementCase
		writes uint64 // 이 요청까지의 장부 기록 누계
	}{
		{enforcementCase{name: "미등록 경로", method: "GET", target: "/missing", status: http.StatusNotFound}, 0},
		{enforcementCase{name: "메서드", method: "DELETE", target: "/v1/messages", status: http.StatusMethodNotAllowed}, 0},
		{enforcementCase{name: "매체 형식", method: "POST", target: "/v1/messages", media: enforcementText, body: "word",
			status: http.StatusUnsupportedMediaType}, 0},
		{enforcementCase{name: "추가 query", method: "GET", target: "/?extra=1", status: http.StatusBadRequest}, 0},
		{enforcementCase{name: "HTML", method: "POST", target: "/v1/messages", media: enforcementJSON,
			body: `{"text":"` + injectionTestHTML + `"}`, status: http.StatusForbidden}, 0},
		{enforcementCase{name: "XSS", method: "POST", target: "/v1/messages", media: enforcementJSON,
			body: `{"text":"` + injectionTestAttr + `"}`, status: http.StatusForbidden}, 1},
		{enforcementCase{name: "SQLi", method: "POST", target: "/v1/messages", media: enforcementJSON,
			body: `{"text":"` + injectionTestSQLi + `"}`, status: http.StatusForbidden}, 2},
	} {
		if w := tc.send(h); w.Code != tc.status {
			t.Errorf("%s: 상태 %d, want %d", tc.name, w.Code, tc.status)
		}
		if got := fake.writes.Load(); got != tc.writes {
			t.Errorf("%s: 장부 기록 %d, want %d", tc.name, got, tc.writes)
		}
	}
	if reached.Load() != 0 || fake.badContext.Load() {
		t.Errorf("원본 도달 %d, 잘못된 장부 맥락 %v", reached.Load(), fake.badContext.Load())
	}
}
