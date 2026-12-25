package gateman

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// entryWaits는 요청자 쪽 연결에만 두는 기한이다. 원본의 처리나 응답 시간은 재지 않는다.
type entryWaits struct {
	body   time.Duration // 일반 본문을 처음 읽을 때부터 끝까지
	file   time.Duration // 통문 파일 본문에서 다음 데이터를 기다리는 시간
	socket time.Duration // 업그레이드한 연결에서 양방향 모두 데이터가 없는 시간
}

var entryDeadlines = entryWaits{body: 15 * time.Second, file: 60 * time.Second, socket: 5 * time.Minute}

// serve는 기한을 걸어 handler를 부른다. conn은 이 요청을 받은 연결이다.
func (e entryWaits) serve(handler http.Handler, conn net.Conn, w http.ResponseWriter, r *http.Request) {
	out := &entryWriter{ResponseWriter: w, idle: e.socket}
	if r.Body != nil && r.Body != http.NoBody {
		out.body = &entryBody{source: r.Body, conn: conn, total: e.body}
		if entryFile(r) {
			out.body.idle = e.file
		}
		// net/http가 원래 본문의 형식을 보고 남은 본문을 처리하므로 사본의 본문만 바꾼다.
		r = r.WithContext(r.Context())
		r.Body = out.body
		defer out.body.finish()
	}
	handler.ServeHTTP(out, r)
	if out.body.timedOut() && !out.wrote {
		out.WriteHeader(http.StatusRequestTimeout)
	}
}

// entryFile은 검사 없이 흘려보내는 통문 파일 예외와 같은 조건이다.
func entryFile(r *http.Request) bool {
	media, params := inspectMedia(r)
	return media == "application/octet-stream" && len(params) == 0 && inspectFile(r)
}

// entryBody는 본문을 읽는 동안에만 연결의 읽기 기한을 건다.
type entryBody struct {
	source  io.ReadCloser
	conn    net.Conn
	total   time.Duration
	idle    time.Duration // 0보다 크면 total 대신 읽을 때마다 새로 거는 기한
	started atomic.Bool
	expired atomic.Bool

	mu  sync.Mutex // 핸들러가 끝난 뒤 다른 고루틴이 다음 요청의 기한을 건드리지 못하게 한다.
	end error      // 있으면 더 읽지 않고 이 오류를 돌려준다.
}

// begin은 전체 기한을 한 번만 건다. 읽지 않은 본문을 net/http가 버리는 시간도 이 기한을 따른다.
func (b *entryBody) begin() {
	if b != nil && b.started.CompareAndSwap(false, true) {
		b.conn.SetReadDeadline(time.Now().Add(b.total))
	}
}

func (b *entryBody) timedOut() bool { return b != nil && b.expired.Load() }

func (b *entryBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.end != nil {
		return 0, b.end
	}
	if b.idle > 0 {
		b.started.Store(true)
		b.conn.SetReadDeadline(time.Now().Add(b.idle))
	} else {
		b.begin()
	}
	n, err := b.source.Read(p)
	b.end = err
	switch {
	case err == io.EOF:
		// 본문이 끝나면 net/http가 연결 끊김을 감시하며 계속 읽는다. 기한이 남으면 처리 중인 요청이 취소된다.
		b.conn.SetReadDeadline(time.Time{})
	case errors.Is(err, os.ErrDeadlineExceeded):
		b.expired.Store(true)
	}
	return n, err
}

func (b *entryBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.begin() // 원래 본문은 닫을 때 남은 데이터를 읽어 버릴 수 있다.
	err := b.source.Close()
	if b.end == nil {
		b.end = http.ErrBodyReadAfterClose
		b.conn.SetReadDeadline(time.Time{})
	}
	return err
}

// finish는 핸들러가 끝난 뒤의 읽기를 막는다. 다 읽지 않은 본문의 기한은 그대로 둔다.
func (b *entryBody) finish() {
	b.begin()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.end == nil {
		b.end = http.ErrBodyReadAfterClose
	}
}

// entryWriter는 본문 기한을 넘긴 요청의 최종 상태를 408로 바꾸고, 넘겨준 연결에 유휴 기한을 건다.
type entryWriter struct {
	http.ResponseWriter
	body  *entryBody // 본문이 없으면 nil
	idle  time.Duration
	wrote bool
}

func (w *entryWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *entryWriter) WriteHeader(status int) {
	if status >= http.StatusOK && !w.wrote { // 1xx는 최종 응답이 아니다.
		w.wrote = true
		w.body.begin()
		if w.body.timedOut() {
			status = http.StatusRequestTimeout
			w.Header().Set("Connection", "close")
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *entryWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// Hijack은 net/http가 연결의 기한을 모두 지운 뒤에 돌아온다. 그래서 연결의 기한 대신 타이머로 잰다.
func (w *entryWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, stream, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	secure, ok := conn.(*tls.Conn)
	if !ok {
		conn.Close()
		return nil, nil, errEntryServe
	}
	timer := time.AfterFunc(w.idle, func() { secure.Close() })
	return &entrySocket{Conn: secure, idle: w.idle, timer: timer}, stream, nil
}

// entrySocket은 어느 방향으로든 데이터가 오가면 유휴 시간을 다시 센다.
// *tls.Conn을 품어 ReverseProxy가 쓰는 CloseWrite를 유지한다.
type entrySocket struct {
	*tls.Conn
	idle  time.Duration
	timer *time.Timer
}

func (s *entrySocket) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	s.progress(n)
	return n, err
}

func (s *entrySocket) Write(p []byte) (int, error) {
	n, err := s.Conn.Write(p)
	s.progress(n)
	return n, err
}

func (s *entrySocket) progress(n int) {
	if n > 0 {
		s.timer.Reset(s.idle)
	}
}

func (s *entrySocket) Close() error {
	s.timer.Stop()
	return s.Conn.Close()
}
