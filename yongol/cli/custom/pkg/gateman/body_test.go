package gateman

import (
	"fmt"
	"testing"
)

// level은 9 이하의 정수다. 지수를 풀어 비교한 결과와 비교 전에 거른 결과를 구분한다.
func TestContractBodyExponent(t *testing.T) {
	c := mustContract(t)
	cases := []struct {
		name, number string
		want         contractIssue
	}{
		{"지수 없음", "3", contractOK},
		{"일반 지수", "3e0", contractOK},
		{"대문자와 양의 부호", "0.03E+2", contractOK},
		{"음의 지수", "30e-1", contractOK},
		{"음수", "-3e2", contractOK},
		{"지수를 푼 값이 범위 밖", "1e1", contractBody},
		{"지수를 푼 값이 정수 아님", "3e-1", contractBody},

		{"세 자리 지수", "3e999", contractBody},
		{"음의 세 자리 지수", "3e-999", contractBody},
		{"네 자리 지수", "3e1000", contractUnsupported},
		{"음의 네 자리 지수", "3e-1000", contractUnsupported},
		{"음수의 네 자리 지수", "-3E+1000", contractUnsupported},
		{"0의 네 자리 지수", "0e1000", contractUnsupported},

		{"0뿐인 지수", "3e0000", contractOK},
		{"앞의 0을 뺀 한 자리", "0.3e+0001", contractOK},
		{"앞의 0을 뺀 음의 한 자리", "30e-0001", contractOK},
		{"앞의 0을 뺀 세 자리", "3e0999", contractBody},
		{"앞의 0을 뺀 네 자리", "3e0001000", contractUnsupported},

		{"장문 지수", "3e12345678901234567890", contractUnsupported},
		{"음의 장문 지수", "3e-12345678901234567890", contractUnsupported},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(`{"title":"a","owner":{"level":%s},"tags":["red"]}`, tc.number)
			r := contractRequest("POST", "/documents", body)
			if got := c.inspect(r, []byte(body)); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// 스키마가 제한하지 않는 자리의 큰 지수도 관찰로만 남기고 집행하지 않는다.
func TestContractBodyExponentObserved(t *testing.T) {
	c := mustContract(t)
	const body = `{"text":"a","other":[1e1000]}`
	for _, enforce := range []bool{false, true} {
		t.Run(fmt.Sprintf("집행=%v", enforce), func(t *testing.T) {
			r := contractRequest("POST", "/notes", body)
			v := newGateBench(enforce).checkHTTP(normalRequest(1), c, r, []byte(body))
			if v.issue != contractUnsupported || !v.anomaly || !v.allowed {
				t.Fatalf("issue=%q anomaly=%v allowed=%v", v.issue, v.anomaly, v.allowed)
			}
		})
	}
}
