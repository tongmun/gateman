package gateman

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 통문 저장소의 실제 명세를 그대로 읽는다. 사본은 두지 않는다.
var tongmunSpec = filepath.Join("..", "..", "..", "..", "..", "..", "tongmun", "yongol", "cli", "api", "openapi.yaml")

// 용골 생성 경로(artifacts/backend/pkg/gateman)는 원본보다 한 단계 얕다.
var tongmunSpecFromArtifacts = filepath.Join("..", "..", "..", "..", "..", "tongmun", "yongol", "cli", "api", "openapi.yaml")

func tongmunContract(t *testing.T) *contract {
	t.Helper()
	spec, err := os.ReadFile(tongmunSpec)
	if errors.Is(err, fs.ErrNotExist) {
		spec, err = os.ReadFile(tongmunSpecFromArtifacts)
	}
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("같은 작업 공간에 통문 명세가 없어 건너뛴다")
	}
	if err != nil {
		t.Fatal("통문 명세를 읽지 못했다")
	}
	c, err := compileContract(spec)
	if err != nil || c == nil {
		t.Fatal("통문 명세를 컴파일하지 못했다")
	}
	return c
}

// 실패해도 요청 값은 출력하지 않는다. 사례 이름과 고정된 판정 문자열만 남긴다.
func wantTongmunIssue(t *testing.T, c *contract, r *request, body []byte, want contractIssue) {
	t.Helper()
	if got := c.inspect(r, body); got != want {
		t.Errorf("판정 = %q, 기대 = %q", got, want)
	}
}

func tongmunPost(target string, body []byte) *request {
	r := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return asRequest(r)
}

func tongmunJSON(t *testing.T, value map[string]any) []byte {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal("합성 본문을 만들지 못했다")
	}
	return body
}

func tongmunPublication() map[string]any {
	return map[string]any{
		"id":          "synthetic-1",
		"topic":       "synthetic.topic",
		"occurred_at": "2026-01-02T03:04:05+09:00",
		"subject":     "synthetic-subject",
		"payload":     map[string]any{"count": 1},
	}
}

func tongmunLogin() map[string]any {
	return map[string]any{
		"name":      "synthetic-desk",
		"publish":   []string{"synthetic.a", "synthetic.b"},
		"subscribe": []string{},
		"key_hash":  strings.Repeat("0a", 32),
	}
}

func tongmunTopics(n int) []string {
	topics := make([]string, n)
	for i := range topics {
		topics[i] = fmt.Sprintf("synthetic.%d", i)
	}
	return topics
}

type tongmunBodyCase struct {
	name   string
	change func(map[string]any)
	want   contractIssue
}

func runTongmunBodies(t *testing.T, target string, base func() map[string]any, cases []tongmunBodyCase) {
	t.Helper()
	c := tongmunContract(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			value := base()
			tc.change(value)
			body := tongmunJSON(t, value)
			wantTongmunIssue(t, c, tongmunPost(target, body), body, tc.want)
		})
	}
}

func setTongmun(key string, value any) func(map[string]any) {
	return func(m map[string]any) { m[key] = value }
}

func dropTongmun(key string) func(map[string]any) {
	return func(m map[string]any) { delete(m, key) }
}

func TestTongmunPublication(t *testing.T) {
	runTongmunBodies(t, "/v1/messages", tongmunPublication, []tongmunBodyCase{
		{"필수 항목만", func(map[string]any) {}, contractOK},
		{"답할 메시지 포함", setTongmun("reply_to", map[string]any{"publisher": "synthetic-peer", "id": "synthetic-0"}), contractOK},
		{"UTC 시각", setTongmun("occurred_at", "2026-01-02T03:04:05Z"), contractOK},
		{"빈 payload", setTongmun("payload", map[string]any{}), contractOK},
		{"중첩 payload", setTongmun("payload", map[string]any{"a": []any{1, "b", nil, map[string]any{"c": true}}}), contractOK},
		{"정의하지 않은 추가 속성", setTongmun("synthetic_extra", true), contractOK},
		{"이름 최대 길이", setTongmun("id", strings.Repeat("a", 256)), contractOK},

		{"id 누락", dropTongmun("id"), contractBody},
		{"topic 누락", dropTongmun("topic"), contractBody},
		{"occurred_at 누락", dropTongmun("occurred_at"), contractBody},
		{"subject 누락", dropTongmun("subject"), contractBody},
		{"payload 누락", dropTongmun("payload"), contractBody},
		{"빈 id", setTongmun("id", ""), contractBody},
		{"이름 길이 초과", setTongmun("id", strings.Repeat("a", 257)), contractBody},
		{"topic 자료형", setTongmun("topic", 1), contractBody},
		{"시간대 없는 시각", setTongmun("occurred_at", "2026-01-02T03:04:05"), contractBody},
		{"날짜만", setTongmun("occurred_at", "2026-01-02"), contractBody},
		{"없는 달", setTongmun("occurred_at", "2026-13-02T03:04:05Z"), contractBody},
		{"payload 배열", setTongmun("payload", []any{}), contractBody},
		{"payload 문자열", setTongmun("payload", "synthetic"), contractBody},
		{"payload null", setTongmun("payload", nil), contractBody},
		{"reply_to null", setTongmun("reply_to", nil), contractBody},
		{"reply_to의 id 누락", setTongmun("reply_to", map[string]any{"publisher": "synthetic-peer"}), contractBody},
		{"reply_to의 빈 publisher", setTongmun("reply_to", map[string]any{"publisher": "", "id": "synthetic-0"}), contractBody},
	})
}

func TestTongmunPublicationEnvelope(t *testing.T) {
	c := tongmunContract(t)
	valid := tongmunJSON(t, tongmunPublication())

	t.Run("charset과 정의하지 않은 헤더", func(t *testing.T) {
		r := tongmunPost("/v1/messages", valid)
		http.Header(r.Header).Set("Content-Type", "application/json; charset=utf-8")
		http.Header(r.Header).Set("X-Synthetic", "1")
		wantTongmunIssue(t, c, r, valid, contractOK)
	})
	t.Run("다른 미디어 형식", func(t *testing.T) {
		r := tongmunPost("/v1/messages", valid)
		http.Header(r.Header).Set("Content-Type", "text/plain")
		wantTongmunIssue(t, c, r, valid, contractMedia)
	})
	t.Run("필수 본문 없음", func(t *testing.T) {
		wantTongmunIssue(t, c, tongmunPost("/v1/messages", nil), nil, contractBody)
	})
	t.Run("깨진 JSON", func(t *testing.T) {
		body := valid[:len(valid)-1]
		wantTongmunIssue(t, c, tongmunPost("/v1/messages", body), body, contractBody)
	})
	t.Run("중복 키", func(t *testing.T) {
		body := append([]byte(`{"id":"synthetic-2",`), valid[1:]...)
		wantTongmunIssue(t, c, tongmunPost("/v1/messages", body), body, contractAmbiguous)
	})
	t.Run("정의하지 않은 query", func(t *testing.T) {
		wantTongmunIssue(t, c, tongmunPost("/v1/messages?synthetic=1", valid), valid, contractExtra)
	})
}

func TestTongmunLoginRequest(t *testing.T) {
	runTongmunBodies(t, "/v1/login/requests", tongmunLogin, []tongmunBodyCase{
		{"정상 청", func(map[string]any) {}, contractOK},
		{"주제 최대 개수", setTongmun("publish", tongmunTopics(64)), contractOK},

		{"name 누락", dropTongmun("name"), contractBody},
		{"publish 누락", dropTongmun("publish"), contractBody},
		{"subscribe 누락", dropTongmun("subscribe"), contractBody},
		{"key_hash 누락", dropTongmun("key_hash"), contractBody},
		{"빈 name", setTongmun("name", ""), contractBody},
		{"publish 중복 주제", setTongmun("publish", []string{"synthetic.a", "synthetic.a"}), contractBody},
		{"subscribe 중복 주제", setTongmun("subscribe", []string{"synthetic.a", "synthetic.a"}), contractBody},
		{"주제 개수 초과", setTongmun("publish", tongmunTopics(65)), contractBody},
		{"빈 주제", setTongmun("subscribe", []string{""}), contractBody},
		{"publish 자료형", setTongmun("publish", "synthetic.a"), contractBody},
		{"해시 대문자", setTongmun("key_hash", strings.Repeat("0A", 32)), contractBody},
		{"해시 63자", setTongmun("key_hash", strings.Repeat("a", 63)), contractBody},
		{"해시 65자", setTongmun("key_hash", strings.Repeat("a", 65)), contractBody},
		{"해시 뒤 줄바꿈", setTongmun("key_hash", strings.Repeat("a", 64)+"\n"), contractBody},
	})
}

func TestTongmunQueries(t *testing.T) {
	c := tongmunContract(t)
	for _, tc := range []struct {
		name, target string
		want         contractIssue
	}{
		{"배달 기본값", "/v1/deliveries", contractOK},
		{"배달 하한", "/v1/deliveries?limit=1&wait=0", contractOK},
		{"배달 상한", "/v1/deliveries?limit=100&wait=30", contractOK},
		{"배달 답 조회", "/v1/deliveries?reply_to_id=synthetic-1", contractOK},
		{"limit 하한 미만", "/v1/deliveries?limit=0", contractQuery},
		{"limit 상한 초과", "/v1/deliveries?limit=101", contractQuery},
		{"limit 문자", "/v1/deliveries?limit=abc", contractQuery},
		{"limit 소수", "/v1/deliveries?limit=1.5", contractQuery},
		{"limit 빈 값", "/v1/deliveries?limit=", contractQuery},
		{"wait 하한 미만", "/v1/deliveries?wait=-1", contractQuery},
		{"wait 상한 초과", "/v1/deliveries?wait=31", contractQuery},
		{"빈 reply_to_id", "/v1/deliveries?reply_to_id=", contractQuery},
		{"limit 중복", "/v1/deliveries?limit=1&limit=2", contractAmbiguous},
		{"배달의 정의하지 않은 query", "/v1/deliveries?synthetic=1", contractExtra},

		{"확인 코드", "/v1/login/requests?user_code=SYNTH-0001", contractOK},
		{"확인 코드 최대 길이", "/v1/login/requests?user_code=" + strings.Repeat("A", 32), contractOK},
		{"확인 코드 누락", "/v1/login/requests", contractQuery},
		{"빈 확인 코드", "/v1/login/requests?user_code=", contractQuery},
		{"확인 코드 길이 초과", "/v1/login/requests?user_code=" + strings.Repeat("A", 33), contractQuery},
		{"확인 코드 중복", "/v1/login/requests?user_code=A&user_code=B", contractAmbiguous},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantTongmunIssue(t, c, asRequest(httptest.NewRequest(http.MethodGet, tc.target, nil)), nil, tc.want)
		})
	}
}

func TestTongmunRoutes(t *testing.T) {
	c := tongmunContract(t)
	t.Run("없는 경로", func(t *testing.T) {
		wantTongmunIssue(t, c, asRequest(httptest.NewRequest(http.MethodGet, "/v1/synthetic", nil)), nil, contractRoute)
	})
	t.Run("없는 메서드", func(t *testing.T) {
		wantTongmunIssue(t, c, asRequest(httptest.NewRequest(http.MethodDelete, "/v1/messages", nil)), nil, contractMethod)
	})
	t.Run("본문을 정의하지 않은 요청의 본문", func(t *testing.T) {
		body := []byte(`{}`)
		r := httptest.NewRequest(http.MethodGet, "/v1/deliveries", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		wantTongmunIssue(t, c, asRequest(r), body, contractExtra)
	})
}
