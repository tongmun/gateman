package gateman

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	entryHeaderWait = 10 * time.Second // TLS 핸드셰이크와 요청 헤더를 각각 기다리는 기한
	entryIdleWait   = 60 * time.Second // 다음 요청을 기다리는 기한
	entryHeaderMax  = 32 << 10         // MaxHeaderBytes. net/http는 여기에 4KiB를 더 읽은 뒤 431로 거절한다.
)

// 오류에는 주소나 원래 오류를 담지 않는다.
var (
	errEntryConfig = errors.New("gateman: 진입점 설정 오류")
	errEntryServe  = errors.New("gateman: 진입점 수신 실패")
)

type entryConnKey struct{}

// entryListener는 동시에 열린 연결 수를 slots의 용량으로 제한한다. 자리가 없으면 새 연결을 수락하지 않는다.
// TLS 아래에서 세므로 핸드셰이크 중인 연결과 업그레이드한 연결도 닫힐 때까지 자리를 차지한다.
type entryListener struct {
	net.Listener
	slots chan struct{}
	done  chan struct{} // Close가 자리를 기다리는 Accept를 깨운다.
	once  sync.Once
}

func newEntryListener(listener net.Listener) *entryListener {
	return &entryListener{Listener: listener, slots: make(chan struct{}, relayLimit), done: make(chan struct{})}
}

func (l *entryListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &entryConn{Conn: conn, release: sync.OnceFunc(func() { <-l.slots })}, nil
}

func (l *entryListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

// entryConn은 원래 연결을 닫은 뒤 자리를 한 번만 돌려준다.
type entryConn struct {
	net.Conn
	release func()
}

func (c *entryConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

// serveEntry는 진입점 하나를 TLS 1.3과 HTTP/1.1로 운영한다. listener는 항상 닫는다.
// 동시 연결은 relayLimit개까지 받는다.
// ctx가 취소되면 업그레이드한 연결까지 바로 끊고, 실행 중인 핸들러가 모두 끝난 뒤 nil을 반환한다.
// handler는 연결을 넘겨받았으면(Hijack) 다 쓸 때까지 반환하지 않아야 한다. ReverseProxy가 그렇다.
// secure는 연결을 받기 전에 TLS 설정을 차례로 보강한다.
func serveEntry(ctx context.Context, listener net.Listener, cert tls.Certificate, handler http.Handler,
	secure ...func(*tls.Config)) error {
	defer listener.Close()
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil || handler == nil {
		return errEntryConfig
	}
	serving, cancel := context.WithCancel(ctx)
	defer cancel()

	var active sync.RWMutex // 핸들러는 읽기 잠금을 쥐고, 종료는 쓰기 잠금으로 모두 끝나기를 기다린다.
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			active.RLock()
			defer active.RUnlock()
			if serving.Err() != nil {
				panic(http.ErrAbortHandler) // 종료 중에 도착한 요청은 답하지 않고 끊는다.
			}
			// 서버는 업그레이드한 연결을 더 관리하지 않으므로 여기서 직접 닫는다.
			conn := r.Context().Value(entryConnKey{}).(net.Conn)
			stop := context.AfterFunc(serving, func() { conn.Close() })
			defer stop()
			entryDeadlines.serve(handler, conn, w, r)
		}),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		Protocols: &protocols,
		// 본문과 업그레이드한 연결의 기한은 요청마다 달라 entryDeadlines가 건다. 응답에는 쓰기 기한을 두지 않는다.
		ReadHeaderTimeout: entryHeaderWait,
		IdleTimeout:       entryIdleWait,
		MaxHeaderBytes:    entryHeaderMax,
		// OPTIONS *도 handler의 Host 검사를 거치게 한다.
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     log.New(io.Discard, "", 0),
		BaseContext:                  func(net.Listener) context.Context { return serving },
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, entryConnKey{}, conn)
		},
	}
	for _, apply := range secure {
		apply(server.TLSConfig)
	}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()

	server.ServeTLS(newEntryListener(listener), "", "") // 항상 오류를 반환하며, 원인은 ctx로 가린다.
	stopped := ctx.Err() != nil
	cancel()
	server.Close() // 첫 Close와 동시에 수락된 연결까지 닫는다.
	active.Lock()
	defer active.Unlock()
	if stopped {
		return nil
	}
	return errEntryServe
}
