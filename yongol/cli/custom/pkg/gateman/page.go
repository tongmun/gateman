package gateman

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	tangerr "github.com/tangine/tangstd/go/pkg/errors"
	"github.com/tongmun/tongmun/go/pkg/ui"
)

// gatePage는 누계만 보여 준다. 조회하지 못한 누계는 0으로 꾸미지 않고 감춘다.
var gatePage = template.Must(template.New("gateman").Parse(ui.Render(`<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>비공개 진입점 · 통문</title>
<link rel="icon" href="data:image/png;base64,{{TONGMUN_FAVICON}}">
<style>/*TONGMUN_UI*/.gate h2{margin:20px 0}.gate dd{margin:0 0 1em;font-variant-numeric:tabular-nums}</style></head>
<body><main class="shell"><header class="top">{{TONGMUN_HOME}}<small class="tm-muted">GateMan · 읽기 전용</small></header>
<section class="tm-heading"><h1>비공개 진입점</h1><a class="button" href="/gateman/">새로고침</a></section>
<p class="tm-muted">이 파드가 시작된 뒤의 누계입니다. 새로고침하면 최근 준비 확인 결과를 표시합니다.</p>
<article class="tm-list gate">{{if not .Available}}<h2 class="tm-error">상태를 확인할 수 없습니다</h2>
<p>잠시 후 새로고침하세요.</p>{{else}}{{if .Ready}}<h2>요청을 받을 준비가 되었습니다</h2>{{else}}<h2 class="tm-error">요청을 받을 준비가 되지 않았습니다</h2>{{end}}
<dl><dt>전달 시도</dt><dd>{{.Observed}}건</dd>
<dt>입력 검사 차단</dt><dd>{{.Blocked}}건</dd>
<dt>계약 거절</dt><dd>{{.Denied}}건</dd>
<dt>관찰·판정 오류</dt><dd{{if .Failures}} class="tm-error"{{end}}>{{.Failures}}건</dd></dl>{{end}}</article>
</main></body></html>`)))

// admitPage는 통문이 인증 헤더를 하나만 붙여 넘긴 입력 없는 GET만 통과시킨다.
func admitPage(gc *gin.Context) error {
	denied := tangerr.New(http.StatusForbidden, "forbidden", "통문 승인 요청만 허용합니다")
	if gc == nil || gc.Request == nil {
		return denied
	}
	gc.Header("Cache-Control", "no-store")
	r := gc.Request
	emails := r.Header.Values("X-Tongmun-Email")
	if r.Method != http.MethodGet || r.ContentLength != 0 || r.URL.RawQuery != "" ||
		len(emails) != 1 || emails[0] == "" || strings.ContainsAny(emails[0], " ,\t\r\n") {
		return denied
	}
	return nil
}

// renderGatePage는 HTML과 그 안의 스타일만 허용하는 CSP를 돌려준다.
func renderGatePage(s gateStatus) (html, policy string, err error) {
	var out strings.Builder
	if err := gatePage.Execute(&out, s); err != nil {
		return "", "", tangerr.New(http.StatusInternalServerError, "internal", "상태 화면을 만들지 못했습니다")
	}
	html = out.String()
	_, tail, _ := strings.Cut(html, "<style>")
	css, _, _ := strings.Cut(tail, "</style>")
	hash := sha256.Sum256([]byte(css))
	return html, "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(hash[:]) +
		"'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", nil
}

// ReadPage는 GET /gateman/의 상태 화면을 content와 policy로 내보낸다.
func ReadPage(c tm.Context, b tm.Backing) error {
	gc, _ := tm.GoContext(c).Value(gin.ContextKey).(*gin.Context)
	if err := admitPage(gc); err != nil {
		return err
	}
	html, policy, err := renderGatePage(readGateStatus(gc.Request.Context()))
	if err != nil {
		return err
	}
	if err := b.Set(c, "content", html); err != nil {
		return err
	}
	return b.Set(c, "policy", policy)
}
