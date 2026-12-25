package gateman

import (
	"fmt"
	"strings"
	"testing"
)

const parameterSpec = `openapi: 3.1.0
info:
  title: Synthetic
  version: 1.0.0
paths:
  /items:
    parameters:
      - name: size
        in: query
        required: true
        schema:
          type: integer
          maximum: 10
      - name: active
        in: query
        schema:
          type: boolean
    get:
      parameters:
        - name: size
          in: query
          schema:
            type: integer
            maximum: 100
        - name: ratio
          in: query
          schema:
            type: number
            minimum: -1
            maximum: 1000
        - name: scores
          in: query
          schema:
            type: array
            maxItems: 2
            items:
              type: number
              maximum: 5
      responses:
        '200':
          description: OK
    delete:
      responses:
        '204':
          description: Deleted
`

func mustParameterContract(t *testing.T) *contract {
	t.Helper()
	c, err := compileContract([]byte(parameterSpec))
	if err != nil {
		t.Fatalf("합성 명세를 컴파일하지 못했다: %v", err)
	}
	return c
}

func TestContractParameters(t *testing.T) {
	c := mustParameterContract(t)
	long := strings.Repeat("9", 40)
	cases := []struct {
		name, method, query string
		want                contractIssue
	}{
		{"boolean 참", "GET", "active=true", contractOK},
		{"boolean 거짓", "GET", "active=false", contractOK},
		{"boolean 대문자", "GET", "active=True", contractQuery},
		{"boolean 숫자", "GET", "active=1", contractQuery},

		{"number 소수", "GET", "ratio=-0.5", contractOK},
		{"number 지수", "GET", "ratio=1e3", contractOK},
		{"number 지수 앞의 0", "GET", "ratio=1e0003", contractOK},
		{"number 세 자리 지수", "GET", "ratio=1e-999", contractOK},
		{"number 범위", "GET", "ratio=1e4", contractQuery},
		{"number 세 자리 지수 범위", "GET", "ratio=1e999", contractQuery},
		{"number 형식", "GET", "ratio=.5", contractQuery},
		{"number 지수 없음", "GET", "ratio=1e", contractQuery},

		{"배열", "GET", "scores=1&scores=2.5", contractOK},
		{"배열 원소 하나", "GET", "scores=1", contractOK},
		{"배열 원소 형식", "GET", "scores=1&scores=a", contractQuery},
		{"배열 원소 범위", "GET", "scores=1&scores=6", contractQuery},
		{"배열 길이", "GET", "scores=1&scores=2&scores=3", contractQuery},

		{"작업별 범위로 덮어씀", "GET", "size=50", contractOK},
		{"작업별 선택 여부로 덮어씀", "GET", "", contractOK},
		{"덮어쓴 범위 위반", "GET", "size=101", contractQuery},
		{"공통 범위 유지", "DELETE", "size=50", contractQuery},
		{"공통 필수 유지", "DELETE", "", contractQuery},
		{"공통 정의 상속", "DELETE", "size=5&active=true", contractOK},

		{"네 자리 지수", "GET", "ratio=1e1000", contractUnsupported},
		{"네 자리 음수 지수", "GET", "ratio=1E-1000", contractUnsupported},
		{"긴 지수", "GET", "ratio=1e" + long, contractUnsupported},
		{"배열의 긴 지수", "GET", "scores=1&scores=1e" + long, contractUnsupported},
		{"긴 지수의 형식 오류", "GET", "ratio=1e" + long + "x", contractQuery},
		{"긴 지수보다 원소 형식 위반 우선", "GET", "scores=1e" + long + "&scores=a", contractQuery},
		{"긴 지수보다 다른 위반 우선", "GET", "ratio=1e" + long + "&scores=6", contractQuery},
		{"모호성보다 긴 지수 우선", "GET", "size=1&size=2&ratio=1e" + long, contractUnsupported},
		{"추가 query보다 긴 지수 우선", "GET", "ratio=1e" + long + "&other=1", contractUnsupported},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := contractRequest(tc.method, "/items?"+tc.query, "")
			if got := c.inspect(r, nil); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// 계산할 수 없는 수와 없는 계약은 관찰만 하고, 기본 인증과 절대 한도는 그대로 둔다.
func TestContractUnsupportedKeepsAccessLimits(t *testing.T) {
	contracts := []struct {
		name string
		c    *contract
	}{
		{"긴 지수", mustParameterContract(t)},
		{"nil 계약", nil},
	}
	access := []struct {
		name   string
		change func(*observation)
		want   bool
	}{
		{"정상", func(*observation) {}, true},
		{"인증 없음", func(o *observation) { o.google = false }, false},
		{"절대 한도 초과", func(o *observation) { o.within = false }, false},
	}
	for _, enforce := range []bool{false, true} {
		for _, contractCase := range contracts {
			for _, tc := range access {
				t.Run(fmt.Sprintf("집행=%v/%s/%s", enforce, contractCase.name, tc.name), func(t *testing.T) {
					r := contractRequest("GET", "/items?ratio=1e1000", "")
					v := newGateBench(enforce).checkHTTP(requestWith(1, tc.change), contractCase.c, r, nil)
					if v.issue != contractUnsupported || !v.anomaly || v.err != nil {
						t.Fatalf("미지원 관찰이 아니다: %+v", v)
					}
					if v.allowed != tc.want {
						t.Fatalf("allowed=%v, 기대=%v", v.allowed, tc.want)
					}
				})
			}
		}
	}
}
