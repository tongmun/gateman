package gateman

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	tangerr "github.com/tangine/tangstd/go/pkg/errors"
)

const pageTestEmail = "ops@example.test"

type pageTestContext struct {
	context.Context
	*tm.MapContext
}

func readTestPage(r *http.Request) (pageTestContext, *httptest.ResponseRecorder, error) {
	w := httptest.NewRecorder()
	gc, _ := gin.CreateTestContext(w)
	gc.Request = r
	c := pageTestContext{context.WithValue(context.Background(), gin.ContextKey, gc), tm.NewContext()}
	err := ReadPage(c, tm.Backing{
		tm.OutSpec{Name: "content", Path: []string{"content"}},
		tm.OutSpec{Name: "policy", Path: []string{"policy"}},
	})
	return c, w, err
}

func TestReadPage(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/gateman/", nil)
	r.Header.Set("X-Tongmun-Email", pageTestEmail)
	c, w, err := readTestPage(r)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	content, _ := c.Get("content")
	html, _ := content.(string)
	if !strings.Contains(html, "<h1>비공개 진입점</h1>") || strings.Contains(html, pageTestEmail) {
		t.Fatal("화면이 없거나 이메일이 노출됨")
	}
	value, _ := c.Get("policy")
	if policy, _ := value.(string); !strings.HasPrefix(policy, "default-src 'none'; ") {
		t.Fatalf("policy = %q", policy)
	}
}

func TestReadPageDenied(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"인증 헤더 없음": func(r *http.Request) { r.Header.Del("X-Tongmun-Email") },
		"빈 인증 헤더":  func(r *http.Request) { r.Header.Set("X-Tongmun-Email", "") },
		"인증 헤더 중복": func(r *http.Request) { r.Header.Add("X-Tongmun-Email", pageTestEmail) },
		"합쳐진 이메일":  func(r *http.Request) { r.Header.Set("X-Tongmun-Email", "a@example.test,b@example.test") },
		"다른 메서드":   func(r *http.Request) { r.Method = http.MethodPost },
		"쿼리":       func(r *http.Request) { r.URL.RawQuery = "a=1" },
		"본문":       func(r *http.Request) { r.ContentLength = 1 },
		"길이 모를 본문": func(r *http.Request) { r.ContentLength = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/gateman/", nil)
			r.Header.Set("X-Tongmun-Email", pageTestEmail)
			change(r)
			c, w, err := readTestPage(r)
			var refused *tangerr.ServiceError
			if !errors.As(err, &refused) || refused.Status != http.StatusForbidden {
				t.Fatalf("err = %v", err)
			}
			if got := w.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q", got)
			}
			if _, ok := c.Get("content"); ok {
				t.Fatal("거절한 요청에 화면을 내보냄")
			}
		})
	}
	if ReadPage(tm.NewContext(), nil) == nil {
		t.Fatal("HTTP 요청이 없는데 허용함")
	}
}

func TestRenderGatePage(t *testing.T) {
	const (
		ready    = "요청을 받을 준비가 되었습니다"
		notReady = "요청을 받을 준비가 되지 않았습니다"
		unknown  = "상태를 확인할 수 없습니다"
	)
	counts := []string{
		"<dt>전달 시도</dt><dd>1201건</dd>", "<dt>입력 검사 차단</dt><dd>1302건</dd>",
		"<dt>계약 거절</dt><dd>1403건</dd>", `<dt>관찰·판정 오류</dt><dd class="tm-error">1504건</dd>`,
	}
	for name, tc := range map[string]struct {
		status       gateStatus
		want, absent []string
	}{
		"준비됨":    {gateStatus{Available: true, Ready: true, Observed: 1201, Blocked: 1302, Denied: 1403, Failures: 1504}, append([]string{ready}, counts...), []string{notReady, unknown}},
		"준비 안 됨": {gateStatus{Available: true, Observed: 1201, Blocked: 1302, Denied: 1403, Failures: 1504}, append([]string{notReady}, counts...), []string{ready, unknown}},
		"오류 없음":  {gateStatus{Available: true, Ready: true}, []string{ready, "<dt>관찰·판정 오류</dt><dd>0건</dd>"}, []string{`class="tm-error"`}},
		"조회 불가":  {gateStatus{Ready: true, Observed: 1201}, []string{unknown}, []string{ready, notReady, "<dl>", "1201건"}},
	} {
		t.Run(name, func(t *testing.T) {
			html, policy, err := renderGatePage(tc.status)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range append(tc.want, `<html lang="ko">`, `class="pine"`, `href="/gateman/"`) {
				if !strings.Contains(html, want) {
					t.Errorf("%q 없음", want)
				}
			}
			for _, absent := range append(tc.absent, "TONGMUN_", "<script", "javascript:", " style=") {
				if strings.Contains(html, absent) {
					t.Errorf("%q 있음", absent)
				}
			}
			if strings.Count(html, "<style>") != 1 {
				t.Fatal("스타일은 하나여야 함")
			}
			css := html[strings.Index(html, "<style>")+len("<style>") : strings.Index(html, "</style>")]
			hash := sha256.Sum256([]byte(css))
			want := "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(hash[:]) + "'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
			if policy != want {
				t.Errorf("policy = %q", policy)
			}
		})
	}
}
