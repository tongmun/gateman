package gateman

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

const (
	relayLimit      = 256              // 동시에 전달하는 연결 수
	relayDialWait   = 5 * time.Second  // 이름 풀이를 포함한 통문 연결 기한
	relayFirstWait  = 10 * time.Second // 양쪽의 첫 데이터를 각각 기다리는 기한
	relayHalfWait   = 30 * time.Second // 한 방향이 끝난 뒤 반대 방향에 주는 기한
	relayAcceptWait = 100 * time.Millisecond

	relayRecordHeader = 5
	relayRecordMax    = 1 << 14
)

// 오류에는 주소나 원래 오류를 담지 않는다.
var (
	errRelayAccept = errors.New("gateman: 연결 수락 실패")
	errRelayLoop   = errors.New("gateman: 통문 주소가 자기 리스너를 가리킴")
	errRelayRecord = errors.New("gateman: TLS 핸드셰이크 아님")
	errRelayHalf   = errors.New("gateman: 단방향 종료 미지원 연결")
)

// relayTLS는 TLS를 종료하지 않고 upstream 한 곳과 원문을 주고받는다.
// ctx가 취소되면 리스너와 모든 연결을 닫고, 정리가 끝난 뒤 nil을 반환한다.
func relayTLS(ctx context.Context, listener net.Listener, upstream string) error {
	ctx, cancel := context.WithCancelCause(ctx)
	var active sync.WaitGroup
	defer active.Wait()
	defer cancel(nil)
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()

	slots := make(chan struct{}, relayLimit)
	for {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return relayStopped(ctx)
		}
		client, err := listener.Accept()
		if err != nil {
			<-slots
			if ctx.Err() != nil {
				return relayStopped(ctx)
			}
			// 파일 기술자 부족은 연결이 끝나면 풀리므로 잠시 뒤 다시 받는다.
			if !errors.Is(err, syscall.EMFILE) && !errors.Is(err, syscall.ENFILE) {
				return errRelayAccept
			}
			select {
			case <-time.After(relayAcceptWait):
			case <-ctx.Done():
			}
			continue
		}
		active.Go(func() {
			defer func() { <-slots }()
			if relayConn(ctx, client, listener.Addr(), upstream) == errRelayLoop {
				cancel(errRelayLoop)
			}
		})
	}
}

// relayStopped는 호출자의 취소와 루프 감지를 구분한다.
func relayStopped(ctx context.Context) error {
	if context.Cause(ctx) == errRelayLoop {
		return errRelayLoop
	}
	return nil
}

// relayConn은 연결 하나를 전달한다. 반환하기 전에 양쪽 연결과 복사 고루틴을 모두 정리한다.
func relayConn(ctx context.Context, client net.Conn, listen net.Addr, upstream string) error {
	var copies sync.WaitGroup
	defer copies.Wait()
	defer client.Close()
	stopClient := context.AfterFunc(ctx, func() { client.Close() })
	defer stopClient()

	// 첫 레코드를 다 받기 전에는 통문에 연결하지 않는다.
	first, err := readRelayRecord(client)
	if err != nil {
		return err
	}
	dialer := net.Dialer{Timeout: relayDialWait}
	server, err := dialer.DialContext(ctx, "tcp", upstream)
	if err != nil {
		return err
	}
	defer server.Close()
	stopServer := context.AfterFunc(ctx, func() { server.Close() })
	defer stopServer()
	if relayLoops(listen, server) {
		return errRelayLoop
	}

	if err := server.SetDeadline(time.Now().Add(relayFirstWait)); err != nil {
		return err
	}
	if _, err := server.Write(first); err != nil {
		return err
	}
	if err := server.SetWriteDeadline(time.Time{}); err != nil {
		return err
	}

	done := make(chan error, 2)
	copies.Go(func() { done <- relayCopy(server, client) })
	copies.Go(func() { done <- relayReply(client, server) })
	if err := <-done; err != nil {
		return err
	}
	timer := time.NewTimer(relayHalfWait)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return nil
	}
}

// readRelayRecord는 기한 안에 첫 TLS 핸드셰이크 레코드를 원문 그대로 읽는다. 내용은 해석하지 않는다.
func readRelayRecord(client net.Conn) ([]byte, error) {
	if err := client.SetReadDeadline(time.Now().Add(relayFirstWait)); err != nil {
		return nil, err
	}
	header := make([]byte, relayRecordHeader)
	if _, err := io.ReadFull(client, header); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(header[3:]))
	if header[0] != 22 || header[1] != 3 || size == 0 || size > relayRecordMax {
		return nil, errRelayRecord
	}
	record := make([]byte, relayRecordHeader+size)
	copy(record, header)
	if _, err := io.ReadFull(client, record[relayRecordHeader:]); err != nil {
		return nil, err
	}
	return record, client.SetReadDeadline(time.Time{})
}

// relayReply는 통문의 첫 응답까지만 기한을 두고 나머지를 전달한다.
func relayReply(client, server net.Conn) error {
	buf := make([]byte, 4096)
	n, err := server.Read(buf)
	if n > 0 {
		if _, err := client.Write(buf[:n]); err != nil {
			return err
		}
	}
	if err != nil && err != io.EOF {
		return err
	}
	if err := server.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	return relayCopy(client, server)
}

// relayCopy는 src가 끝나면 dst의 쓰기 방향만 닫는다.
func relayCopy(dst, src net.Conn) error {
	if _, err := io.Copy(dst, src); err != nil {
		return err
	}
	half, ok := dst.(interface{ CloseWrite() error })
	if !ok {
		return errRelayHalf
	}
	return half.CloseWrite()
}

// relayLoops는 통문으로 연 연결이 자기 리스너에 닿았는지 본다.
// 주소 변환이나 다른 중계기를 거친 루프는 알 수 없으며 relayLimit이 규모를 제한한다.
func relayLoops(listen net.Addr, server net.Conn) bool {
	own, ok := listen.(*net.TCPAddr)
	if !ok {
		return false
	}
	remote, ok := server.RemoteAddr().(*net.TCPAddr)
	if !ok || remote.Port != own.Port {
		return false
	}
	if len(own.IP) != 0 && !own.IP.IsUnspecified() {
		return remote.IP.Equal(own.IP)
	}
	local, ok := server.LocalAddr().(*net.TCPAddr)
	return remote.IP.IsLoopback() || ok && remote.IP.Equal(local.IP)
}
