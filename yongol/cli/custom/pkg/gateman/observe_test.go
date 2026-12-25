package gateman

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// observeTestTongmun은 통문이 선언하는 관측 항목과 같다.
const observeTestTongmun = `x-yongol-observe:
  - {method: GET, path: /, kind: http, auth: session}
  - {method: GET, path: /front, kind: http, auth: session}
  - {method: GET, path: /front/, kind: http, auth: session}
  - {method: GET, path: /api/front/home, kind: http, auth: session}
  - {method: GET, path: /api/tongmun/login, kind: http, auth: public}
  - {method: POST, path: /api/tongmun/session, kind: http, auth: bearer}
  - {method: POST, path: /api/tongmun/logout, kind: http, auth: session}
  - {method: GET, path: /ws, kind: wss, auth: bearer}
`

func observeTestContract(t *testing.T, extension string) *contract {
	t.Helper()
	c, err := compileContract([]byte(contractSpec + extension))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestObserveIssues(t *testing.T) {
	c := observeTestContract(t, observeTestTongmun)
	for _, tc := range []struct {
		name, method, target, upgrade string
		want                          contractIssue
	}{
		{"루트", "GET", "/", "", contractOK},
		{"front", "GET", "/front", "", contractOK},
		{"front 끝 빗금", "GET", "/front/", "", contractOK},
		{"home", "GET", "/api/front/home", "", contractOK},
		{"login", "GET", "/api/tongmun/login", "", contractOK},
		{"session", "POST", "/api/tongmun/session", "", contractOK},
		{"logout", "POST", "/api/tongmun/logout", "", contractOK},
		{"wss", "GET", "/ws", "websocket", contractOK},
		{"wss 대소문자", "GET", "/ws", "WebSocket", contractOK},

		{"wss 아닌 /ws", "GET", "/ws", "", contractHeader},
		{"다른 프로토콜", "GET", "/ws", "h2c", contractHeader},
		{"/ws의 다른 메서드", "POST", "/ws", "websocket", contractMethod},
		{"선언하지 않은 HEAD", "HEAD", "/", "", contractMethod},
		{"선언하지 않은 POST", "POST", "/front", "", contractMethod},
		{"선언하지 않은 GET", "GET", "/api/tongmun/session", "", contractMethod},

		{"끝 빗금 추가", "GET", "/api/front/home/", "", contractRoute},
		{"/ws 하위 경로", "GET", "/ws/tongmun", "websocket", contractRoute},
		{"빗금 중첩", "GET", "/front//", "", contractRoute},
		{"대소문자", "GET", "/Front", "", contractRoute},
		{"퍼센트 표기", "GET", "/%66ront", "", contractRoute},
		{"/ws 퍼센트 표기", "GET", "/%77s", "websocket", contractRoute},
		{"선언하지 않은 경로", "GET", "/missing", "", contractRoute},
		{"추가 query", "GET", "/front?other=1", "", contractExtra},

		{"기존 경로", "GET", "/documents/summary", "", contractOK},
		{"기존 path 위반", "GET", "/documents/0?view=full", "", contractPath},
		{"기존 경로의 퍼센트 표기", "GET", "/documents/%73ummary", "", contractOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := map[string]string{"X-Trace": "ab12"}
			if tc.upgrade != "" {
				header["Connection"], header["Upgrade"] = "Upgrade", tc.upgrade
			}
			meta := entryTestMeta(tc.method, tc.target, header)
			if got := c.inspect(asRequest(meta), nil); got != tc.want {
				t.Errorf("inspect = %q, 기대 = %q", got, tc.want)
			}
			e := newEntryObserver(c)
			e.observe(meta)
			anomalies := uint64(1)
			if tc.want == contractOK {
				anomalies = 0
			}
			wantEntry(t, e, map[contractIssue]uint64{tc.want: 1}, anomalies, 0)
		})
	}
}

// Upgrade가 websocket이어도 Connection에 upgrade 항목이 없으면 WebSocket으로 보지 않는다.
func TestObserveConnection(t *testing.T) {
	c := observeTestContract(t, observeTestTongmun)
	for _, tc := range []struct {
		name   string
		header map[string]string
		want   contractIssue
	}{
		{"두 헤더", map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}, contractOK},
		{"소문자", map[string]string{"Connection": "upgrade", "Upgrade": "websocket"}, contractOK},
		{"대문자", map[string]string{"Connection": "UPGRADE", "Upgrade": "websocket"}, contractOK},
		{"목록 끝", map[string]string{"Connection": "keep-alive, Upgrade", "Upgrade": "websocket"}, contractOK},
		{"목록 처음", map[string]string{"Connection": "upgrade,keep-alive", "Upgrade": "websocket"}, contractOK},
		{"목록 가운데", map[string]string{"Connection": "keep-alive ,\tUpgrade\t, x-other", "Upgrade": "websocket"}, contractOK},

		{"Upgrade만", map[string]string{"Upgrade": "websocket"}, contractHeader},
		{"Connection만", map[string]string{"Connection": "Upgrade"}, contractHeader},
		{"빈 Connection", map[string]string{"Connection": "", "Upgrade": "websocket"}, contractHeader},
		{"다른 값", map[string]string{"Connection": "keep-alive", "Upgrade": "websocket"}, contractHeader},
		{"upgrade 없는 목록", map[string]string{"Connection": "keep-alive, close", "Upgrade": "websocket"}, contractHeader},
		{"뒤가 다른 항목", map[string]string{"Connection": "upgrade-other", "Upgrade": "websocket"}, contractHeader},
		{"앞이 다른 항목", map[string]string{"Connection": "keep-alive, not-upgrade", "Upgrade": "websocket"}, contractHeader},
		{"콤마 없는 나열", map[string]string{"Connection": "keep-alive Upgrade", "Upgrade": "websocket"}, contractHeader},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := entryTestMeta("GET", "/ws", tc.header)
			if got := c.inspect(asRequest(meta), nil); got != tc.want {
				t.Errorf("inspect = %q, 기대 = %q", got, tc.want)
			}
			if got := entryIssue(c, meta); got != tc.want {
				t.Errorf("entryIssue = %q, 기대 = %q", got, tc.want)
			}
		})
	}
}

func TestObserveKeepsInputDiagnosis(t *testing.T) {
	c := observeTestContract(t, observeTestTongmun)
	for _, tc := range []struct {
		name, method, target, body string
		want                       contractIssue
	}{
		{"잘못된 query", "GET", "/front?a=%zz", "", contractQuery},
		{"명세 밖 본문", "POST", "/api/tongmun/session", `{"other":1}`, contractExtra},
		{"깨진 본문", "POST", "/api/tongmun/logout", `{"other":`, contractExtra},
		{"기존 본문 위반", "POST", "/notes", `{"text":1}`, contractBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := c.inspect(contractRequest(tc.method, tc.target, tc.body), []byte(tc.body)); got != tc.want {
				t.Errorf("inspect = %q, 기대 = %q", got, tc.want)
			}
		})
	}
}

func TestObserveAccepts(t *testing.T) {
	const entry = "x-yongol-observe:\n  - {method: %s, path: '%s', kind: http, auth: public}\n"
	for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} {
		c := observeTestContract(t, fmt.Sprintf(entry, method, "/synthetic"))
		if got := c.inspect(contractRequest(method, "/synthetic", ""), nil); got != contractOK {
			t.Errorf("%s: %q", method, got)
		}
	}
	for _, path := range []string{"/A-z_0.9~", "/.well-known/a", "/...", "/documents/", "/documents/7/more"} {
		c := observeTestContract(t, fmt.Sprintf(entry, "GET", path))
		if got := c.inspect(contractRequest("GET", path, ""), nil); got != contractOK {
			t.Errorf("%s: %q", path, got)
		}
	}

	// 같은 경로의 다른 메서드는 kind가 달라도 따로 판정한다.
	c := observeTestContract(t, `x-yongol-observe:
  - {method: GET, path: /ws, kind: wss, auth: bearer}
  - {method: POST, path: /ws, kind: http, auth: session}
`)
	if got := c.inspect(contractRequest("POST", "/ws", ""), nil); got != contractOK {
		t.Errorf("POST /ws = %q", got)
	}
	if got := c.inspect(contractRequest("GET", "/ws", ""), nil); got != contractHeader {
		t.Errorf("GET /ws = %q", got)
	}
}

func TestObserveRejects(t *testing.T) {
	entry := func(method, path, kind, auth string) string {
		return fmt.Sprintf("x-yongol-observe:\n  - {method: %s, path: %s, kind: %s, auth: %s}\n", method, path, kind, auth)
	}
	cases := map[string]string{
		"null":        "x-yongol-observe:\n",
		"빈 배열":        "x-yongol-observe: []\n",
		"객체":          "x-yongol-observe: {method: GET, path: /a, kind: http, auth: public}\n",
		"문자열 항목":      "x-yongol-observe: [GET]\n",
		"빈 항목":        "x-yongol-observe: [{}]\n",
		"auth 누락":     "x-yongol-observe: [{method: GET, path: /a, kind: http}]\n",
		"추가 필드":       "x-yongol-observe: [{method: GET, path: /a, kind: http, auth: public, other: 1}]\n",
		"확장 필드":       "x-yongol-observe: [{method: GET, path: /a, kind: http, auth: public, x-other: 1}]\n",
		"잘못된 필드 이름":   "x-yongol-observe: [{method: GET, path: /a, kind: http, Auth: public}]\n",
		"method 자료형":  entry("1", "/a", "http", "public"),
		"소문자 method":  entry("get", "/a", "http", "public"),
		"TRACE":       entry("TRACE", "/a", "http", "public"),
		"kind":        entry("GET", "/a", "https", "public"),
		"auth":        entry("GET", "/a", "http", "cookie"),
		"auth null":   entry("GET", "/a", "http", "null"),
		"wss의 POST":   entry("POST", "/a", "wss", "bearer"),
		"중복":          entry("GET", "/a", "http", "public") + "  - {method: GET, path: /a, kind: http, auth: session}\n",
		"kind가 다른 중복": entry("GET", "/a", "http", "public") + "  - {method: GET, path: /a, kind: wss, auth: public}\n",
		"기존 경로":       entry("GET", "/notes", "http", "public"),
		"기존 정적 경로":    entry("POST", "/documents/summary", "http", "public"),
		"기존 변수 경로":    entry("POST", "/documents/other", "http", "public"),
	}
	for _, path := range []string{
		"", "a", "//", "//a", "/a//b", "/a//", "/.", "/..", "/a/./b", "/a/../b", "/a/..",
		"/*", "/a/*", "/{id}", "/%61", "/a?b", "/a#b", "/a b", "/a:b", "/가", `/a\n`,
	} {
		cases[fmt.Sprintf("path %q", path)] = entry("GET", `"`+path+`"`, "http", "public")
	}
	for name, extension := range cases {
		t.Run(name, func(t *testing.T) {
			if c, err := compileContract([]byte(contractSpec + extension)); c != nil || err != errContractPaths {
				t.Errorf("명세를 받았거나 오류 범주가 다름: %v", err)
			}
		})
	}
}

// auth 선언은 public이어도 GateMan의 인증과 절대 한도를 대신하지 않는다.
func TestObserveDoesNotAuthorize(t *testing.T) {
	c := observeTestContract(t, observeTestTongmun)
	for _, enforce := range []bool{false, true} {
		for name, change := range map[string]func(*observation){
			"인증 없음":    func(o *observation) { o.google = false },
			"권한 없음":    func(o *observation) { o.authorized = false },
			"절대 한도 초과": func(o *observation) { o.within = false },
		} {
			t.Run(fmt.Sprintf("집행=%v/%s", enforce, name), func(t *testing.T) {
				r := contractRequest("GET", "/api/tongmun/login", "")
				v := newGateBench(enforce).checkHTTP(requestWith(1, change), c, r, nil)
				if v.allowed || v.issue != contractOK {
					t.Errorf("allowed=%v issue=%q", v.allowed, v.issue)
				}
			})
		}
	}
}

// 실제 프록시 경로에서도 WebSocket을 구분하고, 인증 형식 검사와 입력 검사를 그대로 적용해야 한다.
func TestObserveThroughProxy(t *testing.T) {
	h, e := injectionProxyHandler(t, serveModeTongmun, observeTestContract(t, observeTestTongmun),
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	send := func(name string, r *http.Request, want int) {
		t.Helper()
		r.Host = proxyTestHost
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s: 상태 %d, 기대 %d", name, w.Code, want)
		}
	}
	valid := tongctlTestScheme + tongctlTestKey(0)
	send("wss", tongctlTestRequest("GET", "/ws", valid), http.StatusUnauthorized)
	wantEntry(t, e, map[contractIssue]uint64{contractOK: 1}, 0, 0)

	// 아래 요청은 원본에 넘기지 않으므로 관찰 집계도 그대로다.
	want := map[contractIssue]uint64{contractOK: 1}
	send("일반 GET /ws", httptest.NewRequest("GET", "/ws", nil), http.StatusBadRequest)
	wantEntry(t, e, want, 0, 0)
	wantDenials(t, e, contractHeader)
	send("키 없는 wss", tongctlTestRequest("GET", "/ws", ""), http.StatusUnauthorized)
	upgradeOnly := tongctlTestRequest("GET", "/ws", valid)
	upgradeOnly.Header.Del("Connection")
	send("Upgrade만 있는 /ws", upgradeOnly, http.StatusBadRequest)
	for name, text := range map[string]string{
		"HTML": injectionTestHTML, "XSS": injectionTestAttr, "SQLi": injectionTestSQLi,
	} {
		send(name+" query", httptest.NewRequest("GET", "/front?q="+url.QueryEscape(text), nil), http.StatusForbidden)
		r := httptest.NewRequest("POST", "/api/tongmun/session", strings.NewReader(`{"q":"`+text+`"}`))
		r.Header.Set("Content-Type", "application/json")
		send(name+" 본문", r, http.StatusForbidden)
	}
	wantEntry(t, e, want, 0, 0)
	wantDenials(t, e, contractHeader) // 인증 형식과 입력 검사의 거절은 계약 거절로 세지 않는다.
}
