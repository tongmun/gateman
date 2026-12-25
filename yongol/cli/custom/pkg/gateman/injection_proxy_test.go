package gateman

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// 본문과 쿼리는 모두 합성 문구다. 실패 메시지에는 사례 이름, 상태, 길이만 남긴다.
const injectionProxyURI = "X-Synthetic-Uri" // 원본이 받은 RequestURI를 되돌려 주는 응답 헤더

// injectionProxyHandler는 실제 serve 경로와 같은 serveProxy로 루프백 합성 원본 앞의 프록시를 만든다.
func injectionProxyHandler(t *testing.T, mode string, c *contract, origin http.HandlerFunc) (http.Handler, *entryObserver) {
	t.Helper()
	upstream, roots := proxyTestUpstream(t, origin)
	e := newEntryObserver(c)
	h, err := serveProxy(serveConfig{mode: mode, host: proxyTestHost, upstream: upstream.String(), policy: mode}, roots, e)
	if err != nil {
		t.Fatal(err)
	}
	return h, e
}

func injectionProxyHTML(t *testing.T) *contract {
	t.Helper()
	const field = "                text:\n                  type: string\n"
	return entryTestContract(t, field, field+"                  contentMediaType: text/html\n")
}

// injectionProxyText는 정상 문장으로 size바이트의 JSON을 만든다.
func injectionProxyText(size int) string {
	const head, tail = `{"text":"`, `"}`
	room := size - len(head) - len(tail)
	return head + strings.Repeat("word ", room/5+1)[:room] + tail
}

func TestInjectionProxyForwardsOrRefuses(t *testing.T) {
	const (
		jsonType = "application/json"
		formType = "application/x-www-form-urlencoded"
		fileType = "application/octet-stream"
		website  = serveModeWebsite
		tongmun  = serveModeTongmun
		message  = "/v1/messages"
		file     = "/v1/files/content"
	)
	markup := `{"text":"` + injectionTestHTML + `"}`
	// 통문은 명세를 집행하므로 시험하는 경로와 쿼리를 선언한 명세를 쓴다.
	plain, html, strict := mustContract(t), injectionProxyHTML(t), enforcementContract(t)
	for _, c := range []struct {
		name, mode       string
		contract         *contract
		method, target   string
		media, body      string
		chunked          bool
		status           int // 201은 원본의 답이다.
		checked, skipped uint64
	}{
		{"본문 없음", website, plain, "GET", "/a%2Fb?q=a%20b&q=R%26D", "", "", false, 201, 0, 0},
		{"원문 보존", website, plain, "POST", "/notes?q=a+b", jsonType, "{ \"text\" :\t\"\\u0052&D\" }\n", false, 201, 1, 0},
		{"폼 원문 보존", website, plain, "POST", "/notes", formType, "b=R%26D&a=a+b&a=", false, 201, 1, 0},
		{"미상 길이", website, plain, "POST", "/notes", jsonType, `{"text":"word"}`, true, 201, 1, 0},
		{"쿼리 XSS", website, plain, "GET", "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "", "", false, 403, 0, 0},
		{"쿼리 SQLi", website, plain, "GET", "/?q=1%27%20OR%20%271%27%3D%271", "", "", false, 403, 0, 0},
		{"HTML 근거 없음", website, plain, "POST", "/notes", jsonType, markup, false, 403, 1, 0},
		{"HTML 근거 있음", website, html, "POST", "/notes", jsonType, markup, false, 201, 1, 0},
		{"다른 필드의 HTML", website, html, "POST", "/notes", jsonType, `{"text":"a","note":"<b>x</b>"}`, false, 403, 1, 0},
		{"근거 있는 필드의 SQLi", website, html, "POST", "/notes", jsonType, `{"text":"` + injectionTestSQLi + `"}`, false, 403, 1, 0},
		{"미상 길이의 위협", website, plain, "POST", "/notes", jsonType, markup, true, 403, 1, 0},
		{"잘못된 JSON", website, plain, "POST", "/notes", jsonType, `{"text":`, false, 400, 0, 0},
		{"잘못된 쿼리", website, plain, "GET", "/?q=%zz", "", "", false, 400, 0, 0},
		{"크기 초과", website, plain, "POST", "/notes", jsonType, injectionProxyText(inspectBodyLimit + 1), false, 413, 0, 0},
		{"미상 길이 크기 초과", website, plain, "POST", "/notes", jsonType, injectionProxyText(inspectBodyLimit + 1), true, 413, 0, 0},
		{"웹사이트의 바이너리", website, plain, "PUT", file, fileType, "synthetic", false, 415, 0, 0},
		{"통문 큰 JSON", tongmun, strict, "POST", message, jsonType, injectionProxyText(inspectTongmunLimit), false, 201, 1, 0},
		{"통문 미상 길이", tongmun, strict, "POST", message, jsonType, injectionProxyText(inspectBodyLimit + 1), true, 201, 1, 0},
		{"통문 크기 초과", tongmun, strict, "POST", message, jsonType, injectionProxyText(inspectTongmunLimit + 1), false, 413, 0, 0},
		{"통문 미상 길이 초과", tongmun, strict, "POST", message, jsonType, injectionProxyText(inspectTongmunLimit + 1), true, 413, 0, 0},
		{"통문 위협", tongmun, strict, "POST", message, jsonType, markup, false, 403, 1, 0},
		{"통문 파일", tongmun, strict, "PUT", enforcementFileTarget, fileType, "\x00\xff" + injectionTestXSS, false, 201, 0, 1},
		{"통문 파일의 쿼리 위협", tongmun, strict, "PUT", file + "?q=%3Cb%3Ex%3C%2Fb%3E", fileType, "synthetic", false, 403, 0, 1},
		{"통문 다른 경로의 바이너리", tongmun, strict, "PUT", "/v1/other", fileType, "synthetic", false, 415, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			var reached atomic.Int32
			h, e := injectionProxyHandler(t, c.mode, c.contract, func(w http.ResponseWriter, r *http.Request) {
				reached.Add(1)
				body, _ := io.ReadAll(r.Body)
				w.Header().Set(injectionProxyURI, r.RequestURI)
				w.WriteHeader(http.StatusCreated)
				w.Write(body)
			})
			address, pool, stop := entryTestStart(t, h)
			transport := &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "tongmun.test"}, DisableKeepAlives: true,
			}
			client := &http.Client{Timeout: relayTestWait, Transport: transport}

			var body io.Reader
			if c.body != "" {
				body = strings.NewReader(c.body)
			}
			if c.chunked {
				body = io.MultiReader(body) // 길이를 알 수 없게 해 청크로 보낸다.
			}
			r, err := http.NewRequest(c.method, "https://"+address+c.target, body)
			if err != nil {
				t.Fatal(err)
			}
			r.Host = proxyTestHost
			if c.media != "" {
				r.Header.Set("Content-Type", c.media)
			}
			// 길이만 보고 본문을 읽기 전에 거절하는 사례다. 본문을 쓰는 중에 연결이 닫히지 않도록 응답부터 기다린다.
			if !c.chunked && (c.status == http.StatusRequestEntityTooLarge || c.status == http.StatusUnsupportedMediaType) {
				r.Header.Set("Expect", "100-continue")
				transport.ExpectContinueTimeout = relayTestWait
			}
			response, err := client.Do(r)
			if err != nil {
				t.Fatal("응답을 받지 못함")
			}
			got, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil {
				t.Fatal("응답 본문을 끝까지 읽지 못함")
			}
			stop()

			var forwarded uint64
			want := ""
			if c.status == http.StatusCreated {
				forwarded, want = 1, c.body
				if response.Header.Get(injectionProxyURI) != c.target {
					t.Error("원본이 받은 경로나 쿼리가 다름")
				}
			}
			if response.StatusCode != c.status || string(got) != want {
				t.Errorf("상태 %d, 본문 %d바이트, want %d, %d바이트", response.StatusCode, len(got), c.status, len(want))
			}
			e.mu.Lock()
			defer e.mu.Unlock()
			if uint64(reached.Load()) != forwarded || e.observed != forwarded {
				t.Errorf("원본 도달 %d, 관찰 %d, want %d", reached.Load(), e.observed, forwarded)
			}
			if i := e.injection; i.inspected != 1 || i.checked != c.checked || i.skipped != c.skipped || i.blocked != 1-forwarded {
				t.Errorf("검사 집계 = %+v", i)
			}
		})
	}
}

// loadServe가 만든 핸들러도 검사를 거쳐야 한다. 모두 거절되는 요청이라 네트워크에 닿지 않는다.
func TestLoadServeInspects(t *testing.T) {
	for _, c := range []struct{ mode, host, entry string }{
		{serveModeWebsite, serveTestHost, serveTestWebsite},
		{serveModeTongmun, serveTongmunHost, serveTestTongmun},
	} {
		t.Run(c.mode, func(t *testing.T) {
			cert, key := serveTestPair(t, c.host, x509.ExtKeyUsageServerAuth, time.Hour)
			dir := t.TempDir()
			for name, text := range map[string]string{
				"entry.json": c.entry, c.mode + ".yaml": contractSpec, "tls.crt": cert, "tls.key": key, "ca.crt": cert,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			e, err := loadServe(dir, dir)
			if err != nil {
				t.Fatal(err)
			}
			r := injectionTestQuery(injectionTestXSS)
			r.URL.Scheme, r.URL.Host, r.RequestURI, r.Host = "", "", r.URL.RequestURI(), c.host
			w := httptest.NewRecorder()
			e.handler.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden || w.Body.Len() != 0 {
				t.Errorf("상태 %d, 본문 %d바이트", w.Code, w.Body.Len())
			}
			if e.observer.observed != 0 || e.observer.injection.blocked != 1 {
				t.Errorf("관찰 %d, 거절 %d", e.observer.observed, e.observer.injection.blocked)
			}

			// 기존 Host 거부가 검사보다 먼저다.
			r.Host = "other.example.invalid"
			w = httptest.NewRecorder()
			e.handler.ServeHTTP(w, r)
			if w.Code != http.StatusMisdirectedRequest || e.observer.injection.inspected != 1 {
				t.Errorf("상태 %d, 검사 %d", w.Code, e.observer.injection.inspected)
			}
		})
	}
}

// 파일은 올리기가 끝나기 전에 첫 조각이 원본에 닿아야 한다.
func TestInjectionProxyStreamsFile(t *testing.T) {
	first := make(chan struct{})
	h, _ := injectionProxyHandler(t, serveModeTongmun, enforcementContract(t), func(w http.ResponseWriter, r *http.Request) {
		head := make([]byte, 3)
		if _, err := io.ReadFull(r.Body, head); err != nil {
			return
		}
		close(first)
		rest, _ := io.ReadAll(r.Body)
		w.Write(append(head, rest...))
	})
	address, pool, stop := entryTestStart(t, h)
	conn := entryTestDial(t, address, pool)
	if _, err := io.WriteString(conn, "PUT "+enforcementFileTarget+" HTTP/1.1\r\nHost: "+proxyTestHost+
		"\r\nContent-Type: application/octet-stream\r\nContent-Length: 6\r\n\r\none"); err != nil {
		t.Fatal(err)
	}
	entryTestWait(t, first, "파일의 첫 조각")
	if _, err := io.WriteString(conn, "two"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "onetwo" {
		t.Errorf("상태 %d, 본문 %d바이트: %v", response.StatusCode, len(body), err)
	}
	stop()
}

func TestInjectionProxyKeepsBrowserSocket(t *testing.T) {
	h, e := injectionProxyHandler(t, serveModeTongmun, enforcementContract(t), func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
			"Sec-WebSocket-Accept: "+browserTestAccept+"\r\n\r\n"+browserTestPush)
	})
	address, pool, stop := entryTestStart(t, h)
	conn := entryTestDial(t, address, pool)
	r := browserTestRequest(http.MethodGet, "/ws/tongmun")
	if err := r.Write(conn); err != nil {
		t.Fatal(err)
	}
	stream := bufio.NewReader(conn)
	response, err := http.ReadResponse(stream, r)
	if err != nil {
		t.Fatal(err)
	}
	push := make([]byte, len(browserTestPush))
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("상태 %d", response.StatusCode)
	}
	if _, err := io.ReadFull(stream, push); err != nil || string(push) != browserTestPush {
		t.Errorf("알림 %d바이트: %v", len(push), err)
	}
	stop()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.observed != 1 || e.injection.inspected != 1 || e.injection.blocked != 0 {
		t.Errorf("관찰 %d, 검사 집계 = %+v", e.observed, e.injection)
	}
}

// 큰 JSON은 전달이 끝날 때까지 자리를 쥐고, 기다리는 요청은 취소할 수 있어야 한다.
func TestInjectionProxyLargeBodySlots(t *testing.T) {
	entered, release := make(chan struct{}, serveLargeBodies), make(chan struct{})
	var free atomic.Int32
	h, _ := injectionProxyHandler(t, serveModeTongmun, enforcementContract(t), func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/v1/hold" {
			entered <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
			}
		} else {
			free.Add(1)
		}
		w.WriteHeader(http.StatusCreated)
	})
	ctx, cancel := context.WithTimeout(t.Context(), relayTestWait)
	defer cancel()
	send := func(ctx context.Context, method, target, media, body string) int {
		r := httptest.NewRequest(method, target, strings.NewReader(body)).WithContext(ctx)
		r.Host = proxyTestHost
		r.Header.Set("Content-Type", media)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	const jsonType = "application/json"
	large := injectionProxyText(inspectBodyLimit + 1)

	held := make(chan int, serveLargeBodies)
	for range serveLargeBodies {
		go func() { held <- send(ctx, "POST", "/v1/hold", jsonType, large) }()
	}
	for range serveLargeBodies {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("큰 본문이 원본에 도착하지 않음")
		}
	}

	// 자리가 차도 작은 본문과 파일은 지나간다.
	if got := send(ctx, "POST", "/v1/free", jsonType, `{"text":"word"}`); got != http.StatusCreated {
		t.Errorf("작은 본문: 상태 %d", got)
	}
	if got := send(ctx, "PUT", enforcementFileTarget, "application/octet-stream", large); got != http.StatusCreated {
		t.Errorf("파일: 상태 %d", got)
	}

	waiting, abandon := context.WithCancel(ctx)
	defer abandon()
	waited := make(chan int, 1)
	go func() { waited <- send(waiting, "POST", "/v1/free", jsonType, large) }()
	select {
	case got := <-waited:
		t.Fatalf("자리가 없는데 끝남: 상태 %d", got)
	case <-time.After(50 * time.Millisecond):
	}
	abandon()
	select {
	case got := <-waited:
		if got != http.StatusServiceUnavailable {
			t.Errorf("취소한 요청: 상태 %d", got)
		}
	case <-ctx.Done():
		t.Fatal("취소한 요청이 끝나지 않음")
	}
	if got := free.Load(); got != 2 {
		t.Errorf("원본 도달 %d, want 2", got)
	}

	close(release)
	for range serveLargeBodies {
		if got := <-held; got != http.StatusCreated {
			t.Errorf("자리를 쥔 요청: 상태 %d", got)
		}
	}
	// 전달하거나 거절한 요청이 자리를 돌려주지 않으면 기한까지 기다린 뒤 503이 된다.
	threat := `{"a":"` + injectionTestHTML + `",` + large[1:]
	for range serveLargeBodies + 1 {
		if got := send(ctx, "POST", "/v1/free", jsonType, threat); got != http.StatusForbidden {
			t.Fatalf("큰 위협 본문: 상태 %d", got)
		}
		if got := send(ctx, "POST", "/v1/free", jsonType, large); got != http.StatusCreated {
			t.Fatalf("큰 정상 본문: 상태 %d", got)
		}
	}
}
