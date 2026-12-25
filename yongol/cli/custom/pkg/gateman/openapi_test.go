package gateman

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const contractSpec = `openapi: 3.1.0
info:
  title: Synthetic
  version: 1.0.0
paths:
  /documents/{id}:
    parameters:
      - $ref: '#/components/parameters/DocumentID'
    get:
      operationId: GetDocument
      parameters:
        - name: view
          in: query
          required: true
          schema:
            type: string
            enum: [full, brief]
        - name: limit
          in: query
          schema:
            type: integer
            minimum: 1
            maximum: 100
        - name: X-Trace
          in: header
          required: true
          schema:
            $ref: '#/components/schemas/Trace'
      responses:
        '200':
          description: OK
  /documents/summary:
    get:
      operationId: SummarizeDocuments
      responses:
        '200':
          description: OK
  /documents:
    post:
      operationId: CreateDocument
      requestBody:
        $ref: '#/components/requestBodies/Document'
      responses:
        '201':
          description: Created
  /notes:
    post:
      operationId: CreateNote
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [text]
              properties:
                text:
                  type: string
      responses:
        '201':
          description: Created
components:
  parameters:
    DocumentID:
      name: id
      in: path
      required: true
      schema:
        type: integer
        minimum: 1
  requestBodies:
    Document:
      required: true
      content:
        application/json:
          schema:
            $ref: '#/components/schemas/Document'
  schemas:
    Trace:
      type: string
      pattern: '^[a-z]{2}[0-9]{2}$'
    Document:
      type: object
      required: [title, owner, tags]
      additionalProperties: false
      properties:
        title:
          type: string
        owner:
          $ref: '#/components/schemas/Owner'
        tags:
          type: array
          minItems: 1
          items:
            type: string
            enum: [red, blue]
    Owner:
      type: object
      required: [level]
      additionalProperties: false
      properties:
        level:
          type: integer
          maximum: 9
`

const (
	validTarget   = "/documents/7?view=full"
	validDocument = `{"title":"a","owner":{"level":3},"tags":["red","blue"]}`
)

func mustContract(t *testing.T) *contract {
	t.Helper()
	c, err := compileContract([]byte(contractSpec))
	if err != nil || c == nil {
		t.Fatalf("합성 명세를 컴파일하지 못했다: %v", err)
	}
	return c
}

// asRequest는 시험용 HTTP 요청을 판정용 자료로 옮긴다. 헤더는 원본과 공유한다.
func asRequest(r *http.Request) *request {
	return &request{Method: r.Method, URL: r.URL, Header: r.Header}
}

// contractRequest는 네트워크 없이 요청을 만든다. 조회에는 필수 헤더, 본문에는 JSON 형식을 붙인다.
func contractRequest(method, target, body string) *request {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if method == http.MethodGet {
		r.Header.Set("X-Trace", "ab12")
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	return asRequest(r)
}

func TestContractInspect(t *testing.T) {
	c := mustContract(t)
	header := func(name string, values ...string) func(*request) {
		return func(r *request) {
			h := http.Header(r.Header)
			h.Del(name)
			for _, v := range values {
				h.Add(name, v)
			}
		}
	}
	cases := []struct {
		name, method, target, body string
		change                     func(*request)
		want                       contractIssue
	}{
		{"정상 조회", "GET", validTarget, "", nil, contractOK},
		{"숫자 query", "GET", validTarget + "&limit=100", "", nil, contractOK},
		{"정적 경로 우선", "GET", "/documents/summary", "", nil, contractOK},
		{"미정의 header", "GET", validTarget, "", header("X-Other", "1"), contractOK},

		{"없는 경로", "GET", "/missing", "", nil, contractRoute},
		{"더 깊은 경로", "GET", "/documents/7/more", "", nil, contractRoute},
		{"없는 메서드", "DELETE", "/documents/7", "", nil, contractMethod},
		{"path 형식", "GET", "/documents/zero?view=full", "", nil, contractPath},
		{"path 범위", "GET", "/documents/0?view=full", "", nil, contractPath},

		{"query 누락", "GET", "/documents/7", "", nil, contractQuery},
		{"query enum", "GET", "/documents/7?view=other", "", nil, contractQuery},
		{"query 숫자 형식", "GET", validTarget + "&limit=abc", "", nil, contractQuery},
		{"query 정수 아님", "GET", validTarget + "&limit=1.5", "", nil, contractQuery},
		{"query 범위", "GET", validTarget + "&limit=101", "", nil, contractQuery},
		{"query 중복", "GET", validTarget + "&view=brief", "", nil, contractAmbiguous},
		{"추가 query", "GET", validTarget + "&other=1", "", nil, contractExtra},

		{"header 누락", "GET", validTarget, "", header("X-Trace"), contractHeader},
		{"header 패턴", "GET", validTarget, "", header("X-Trace", "12ab"), contractHeader},
		{"header 중복", "GET", validTarget, "", header("X-Trace", "ab12", "cd34"), contractAmbiguous},

		{"정상 본문", "POST", "/documents", validDocument, nil, contractOK},
		{"charset", "POST", "/documents", validDocument, header("Content-Type", "application/json; charset=utf-8"), contractOK},
		{"추가 속성 허용", "POST", "/notes", `{"text":"a","other":1}`, nil, contractOK},
		{"필수 본문 누락", "POST", "/documents", "", header("Content-Type", "application/json"), contractBody},
		{"잘못된 JSON", "POST", "/documents", `{"title":`, nil, contractBody},
		{"JSON 뒤 자료", "POST", "/notes", `{"text":"a"} {}`, nil, contractBody},
		{"필수 속성 누락", "POST", "/documents", `{"title":"a","tags":["red"]}`, nil, contractBody},
		{"중첩 속성 범위", "POST", "/documents", `{"title":"a","owner":{"level":10},"tags":["red"]}`, nil, contractBody},
		{"빈 배열", "POST", "/documents", `{"title":"a","owner":{"level":3},"tags":[]}`, nil, contractBody},
		{"배열 항목 enum", "POST", "/documents", `{"title":"a","owner":{"level":3},"tags":["green"]}`, nil, contractBody},
		{"추가 속성 금지", "POST", "/documents", `{"title":"a","owner":{"level":3},"tags":["red"],"other":1}`, nil, contractBody},
		{"중첩 추가 속성 금지", "POST", "/documents", `{"title":"a","owner":{"level":3,"other":1},"tags":["red"]}`, nil, contractBody},
		{"중복 키", "POST", "/notes", `{"text":"a","text":"b"}`, nil, contractAmbiguous},
		{"중첩 중복 키", "POST", "/documents", `{"title":"a","owner":{"level":3,"level":4},"tags":["red"]}`, nil, contractAmbiguous},
		{"Content-Type 불일치", "POST", "/documents", validDocument, header("Content-Type", "text/plain"), contractMedia},
		{"Content-Type 누락", "POST", "/documents", validDocument, header("Content-Type"), contractMedia},
		{"명세 밖 본문", "GET", validTarget, `{"other":1}`, nil, contractExtra},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := contractRequest(tc.method, tc.target, tc.body)
			if tc.change != nil {
				tc.change(r)
			}
			if got := c.inspect(r, []byte(tc.body)); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestContractCompileRejects(t *testing.T) {
	const marker = "secretmarker"
	const traceRef = "$ref: '#/components/schemas/Trace'"
	paths := contractSpec[strings.Index(contractSpec, "paths:\n"):strings.Index(contractSpec, "components:\n")]
	cases := []struct {
		name, old, new string
		want           error
	}{
		{"깨진 YAML", "info:", "info: [" + marker, errContractDocument},
		{"미지원 판", "openapi: 3.1.0", "openapi: " + marker, errContractVersion},
		{"미지원 방언", "paths:\n", "jsonSchemaDialect: https://example.invalid/" + marker + "\npaths:\n", errContractVersion},
		{"외부 URL 참조", traceRef, "$ref: 'https://example.invalid/" + marker + ".yaml#/Trace'", errContractDocument},
		{"외부 파일 참조", traceRef, "$ref: './" + marker + ".yaml#/Trace'", errContractDocument},
		{"없는 로컬 참조", traceRef, "$ref: '#/components/schemas/" + marker + "'", errParameters},
		{"잘못된 패턴", "'^[a-z]{2}[0-9]{2}$'", "'(" + marker + "'", errParameters},
		{"미지원 query 형식", "in: query\n          required: true", "in: query\n          style: deepObject\n          description: " + marker + "\n          required: true", errParameters},
		{"선언 없는 path 변수", "/documents/{id}:", "/documents/{" + marker + "}:", errParameters},
		{"미지원 본문 형식", "          application/json:\n", "          text/" + marker + ":\n", errBodyContract},

		{"문서 servers의 경로 접두사", "paths:\n", "servers:\n  - url: https://example.invalid/" + marker + "\npaths:\n", errContractServers},
		{"경로 servers의 경로 접두사", "  /notes:\n", "  /notes:\n    servers:\n      - url: /" + marker + "\n", errContractServers},
		{"작업 servers의 경로 접두사", "      operationId: CreateNote\n", "      servers:\n        - url: /" + marker + "\n", errContractServers},

		{"paths 없음", paths, "", errContractPaths},
		{"빈 paths", paths, "paths: {}\n", errContractPaths},
		{"확장 필드뿐인 paths", paths, "paths:\n  x-" + marker + ": true\n", errContractPaths},
		{"값 없는 경로", "  /notes:\n", "  /" + marker + ":\n  /notes:\n", errContractPaths},
		{"빈 경로", "  /notes:\n", "  /" + marker + ": {}\n  /notes:\n", errContractPaths},
		{"메서드 없는 경로", "  /notes:\n", "  /empty:\n    summary: " + marker + "\n    parameters: []\n    x-" + marker + ": true\n  /notes:\n", errContractPaths},
		{"미지원 메서드", "    post:\n      operationId: CreateNote", "    " + marker + ":\n      operationId: CreateNote", errContractPaths},
		{"겹치는 경로", "  /notes:\n", "  /n%6Ftes:\n    get:\n      summary: " + marker + "\n  /notes:\n", errContractPaths},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := strings.Replace(contractSpec, tc.old, tc.new, 1)
			if spec == contractSpec {
				t.Fatal("시험 명세가 바뀌지 않았다")
			}
			c, err := compileContract([]byte(spec))
			if err == nil || c != nil {
				t.Fatal("잘못된 명세를 받았다")
			}
			if err != tc.want { // 감싼 오류도 허용하지 않는다.
				t.Errorf("오류 범주가 다르다. 기대 = %v", tc.want)
			}
			text := fmt.Sprintf("%v %+v %#v", err, err, err)
			for _, hidden := range []string{marker, "/documents", "Trace", "example.invalid"} {
				if strings.Contains(text, hidden) {
					t.Fatalf("오류에 명세 내용 %q가 남았다", hidden)
				}
			}
		})
	}
}

func TestContractCheckHTTP(t *testing.T) {
	c := mustContract(t)
	const marker = "secretmarker"
	cases := []struct {
		name, method, target, body string
		issue                      contractIssue
		enforced                   bool // 집행 모드에서 통과하는가
	}{
		{"정상", "GET", validTarget, "", contractOK, true},
		{"없는 경로", "GET", "/" + marker, "", contractRoute, false},
		{"없는 메서드", "DELETE", "/documents/7", "", contractMethod, false},
		{"path 위반", "GET", "/documents/" + marker + "?view=full", "", contractPath, false},
		{"query 위반", "GET", "/documents/7?view=" + marker, "", contractQuery, false},
		{"본문 위반", "POST", "/notes", `{"text":["` + marker + `"]}`, contractBody, false},
		{"추가 query는 관찰만", "GET", validTarget + "&" + marker + "=1", "", contractExtra, true},
		{"명세 밖 본문은 관찰만", "GET", validTarget, `{"` + marker + `":1}`, contractExtra, true},
		{"중복 키는 관찰만", "POST", "/notes", `{"text":"a","text":"` + marker + `"}`, contractAmbiguous, true},
	}
	for _, enforce := range []bool{false, true} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("집행=%v/%s", enforce, tc.name), func(t *testing.T) {
				b, l := newGateBench(enforce), &brokenLedger{}
				b.ledger = l
				for event := uint64(1); event <= 3; event++ {
					r := contractRequest(tc.method, tc.target, tc.body)
					v := b.checkHTTP(normalRequest(event), c, r, []byte(tc.body))
					if v.issue != tc.issue || v.anomaly != (tc.issue != contractOK) {
						t.Fatalf("issue=%q anomaly=%v, 기대 issue=%q", v.issue, v.anomaly, tc.issue)
					}
					if want := !enforce || tc.enforced; v.allowed != want {
						t.Fatalf("allowed=%v, 기대=%v", v.allowed, want)
					}
					if v.err != nil || !v.until.IsZero() || v.queued {
						t.Fatal("명세 불일치로 오류, IP 제한 또는 검토를 만들었다")
					}
					if strings.Contains(fmt.Sprintf("%+v", v), marker) {
						t.Fatal("판정에 요청 내용이 남았다")
					}
				}
				if l.records != 0 || len(b.queue.items) != 0 {
					t.Fatalf("장부 기록 %d건, hacker 의뢰 %d건을 만들었다", l.records, len(b.queue.items))
				}
			})
		}
	}
}

func TestContractDoesNotReplaceAuthorization(t *testing.T) {
	c := mustContract(t)
	for _, enforce := range []bool{false, true} {
		for name, change := range map[string]func(*observation){
			"인증 없음":    func(o *observation) { o.google = false },
			"절대 한도 초과": func(o *observation) { o.within = false },
		} {
			t.Run(fmt.Sprintf("집행=%v/%s", enforce, name), func(t *testing.T) {
				r := contractRequest("GET", validTarget, "")
				if v := newGateBench(enforce).checkHTTP(requestWith(1, change), c, r, nil); v.allowed {
					t.Fatal("명세에 맞는다는 이유로 통과했다")
				}
			})
		}
	}
}
