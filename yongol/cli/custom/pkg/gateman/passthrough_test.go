package gateman

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

const relayTestWait = 5 * time.Second

// relayTestRecord는 길이 1인 합성 핸드셰이크 레코드다.
var relayTestRecord = []byte{22, 3, 1, 0, 1, 'x'}

func relayTestListen(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

// relayTestStart는 중계를 시작하고 주소, 취소 함수, 결과 채널을 돌려준다.
func relayTestStart(t *testing.T, upstream string) (string, context.CancelFunc, <-chan error) {
	t.Helper()
	listener := relayTestListen(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	result := make(chan error, 1)
	go func() { result <- relayTLS(ctx, listener, upstream) }()
	return listener.Addr().String(), cancel, result
}

func relayTestDial(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, relayTestWait)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(relayTestWait)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func relayTestResult(t *testing.T, result <-chan error, want error) {
	t.Helper()
	select {
	case err := <-result:
		if err != want {
			t.Fatalf("relayTLS = %v, want %v", err, want)
		}
	case <-time.After(relayTestWait):
		t.Fatal("relayTLS가 끝나지 않음")
	}
}

// relayTestCerts는 합성 CA와 서버·클라이언트 인증서를 만든다.
func relayTestCerts(t *testing.T) (*x509.CertPool, tls.Certificate, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)

	issue := func(serial int64, name string, usage x509.ExtKeyUsage) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	return pool, issue(2, "tongmun.test", x509.ExtKeyUsageServerAuth), issue(3, "client.test", x509.ExtKeyUsageClientAuth)
}

func TestRelayTLSMutualTLS(t *testing.T) {
	pool, serverCert, clientCert := relayTestCerts(t)
	for _, tc := range []struct {
		name  string
		certs []tls.Certificate
	}{
		{"인증서 보존", []tls.Certificate{clientCert}},
		{"인증서 미제시", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := relayTestListen(t)
			type handshake struct {
				peer []byte
				err  error
			}
			seen := make(chan handshake, 1)
			go func() {
				raw, err := upstream.Accept()
				if err != nil {
					seen <- handshake{err: err}
					return
				}
				defer raw.Close()
				raw.SetDeadline(time.Now().Add(relayTestWait))
				conn := tls.Server(raw, &tls.Config{
					MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
					ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
				})
				if err := conn.Handshake(); err != nil {
					seen <- handshake{err: err}
					return
				}
				seen <- handshake{peer: conn.ConnectionState().PeerCertificates[0].Raw}
				io.Copy(conn, conn)
				conn.CloseWrite()
			}()

			address, cancel, result := relayTestStart(t, upstream.Addr().String())
			conn := tls.Client(relayTestDial(t, address), &tls.Config{
				MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "tongmun.test", Certificates: tc.certs,
			})
			// TLS 1.3에서는 인증서 거절이 클라이언트의 첫 읽기에서 드러날 수 있다.
			message := bytes.Repeat([]byte("synthetic"), 10000)
			go func() {
				if _, err := conn.Write(message); err == nil {
					conn.CloseWrite()
				}
			}()
			echo, err := io.ReadAll(conn)

			var got handshake
			select {
			case got = <-seen:
			case <-time.After(relayTestWait):
				t.Fatal("통문 핸드셰이크 결과 없음")
			}
			if tc.certs == nil {
				if got.err == nil || err == nil || len(echo) != 0 {
					t.Fatalf("인증서 없이 통과: server=%v client=%v bytes=%d", got.err, err, len(echo))
				}
			} else {
				if got.err != nil || err != nil || !bytes.Equal(echo, message) {
					t.Fatalf("에코 실패: server=%v client=%v bytes=%d", got.err, err, len(echo))
				}
				if !bytes.Equal(got.peer, clientCert.Certificate[0]) {
					t.Fatal("통문이 받은 인증서가 원래 클라이언트의 것이 아님")
				}
			}
			cancel()
			relayTestResult(t, result, nil)
		})
	}
}

func TestRelayTLSHalfClose(t *testing.T) {
	upstream := relayTestListen(t)
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(relayTestWait))
		// 클라이언트의 쓰기 종료를 받은 뒤에야 답한다.
		if got, err := io.ReadAll(conn); err == nil {
			conn.Write(got)
		}
	}()
	address, cancel, result := relayTestStart(t, upstream.Addr().String())
	conn := relayTestDial(t, address)
	sent := append(bytes.Clone(relayTestRecord), "tail"...)
	if _, err := conn.Write(sent); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(conn); err != nil || !bytes.Equal(got, sent) {
		t.Fatalf("got %d bytes, err %v", len(got), err)
	}
	cancel()
	relayTestResult(t, result, nil)
}

func TestRelayTLSCancel(t *testing.T) {
	upstream := relayTestListen(t)
	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := upstream.Accept(); err == nil {
			accepted <- conn
		}
	}()
	address, cancel, result := relayTestStart(t, upstream.Addr().String())
	silent := relayTestDial(t, address)
	active := relayTestDial(t, address)
	if _, err := active.Write(relayTestRecord); err != nil {
		t.Fatal(err)
	}
	var server net.Conn
	select {
	case server = <-accepted:
	case <-time.After(relayTestWait):
		t.Fatal("통문에 연결되지 않음")
	}
	defer server.Close()
	server.SetDeadline(time.Now().Add(relayTestWait))
	if _, err := io.ReadFull(server, make([]byte, len(relayTestRecord))); err != nil {
		t.Fatal(err)
	}

	cancel()
	relayTestResult(t, result, nil)
	for name, conn := range map[string]net.Conn{"무응답": silent, "활성": active, "통문": server} {
		if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s 연결이 닫히지 않음: %v", name, err)
		}
	}
	if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		conn.Close()
		t.Error("리스너가 닫히지 않음")
	}
}

func TestRelayTLSLoop(t *testing.T) {
	listener := relayTestListen(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- relayTLS(ctx, listener, listener.Addr().String()) }()
	if _, err := relayTestDial(t, listener.Addr().String()).Write(relayTestRecord); err != nil {
		t.Fatal(err)
	}
	relayTestResult(t, result, errRelayLoop)
}

func TestReadRelayRecord(t *testing.T) {
	for _, tc := range []struct {
		name string
		sent []byte
		want error
	}{
		{"무응답", nil, os.ErrDeadlineExceeded},
		{"레코드 일부", relayTestRecord[:5], os.ErrDeadlineExceeded},
		{"평문", []byte("GET /"), errRelayRecord},
		{"정상", relayTestRecord, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, relay := net.Pipe()
				defer client.Close()
				defer relay.Close()
				go client.Write(tc.sent)
				start := time.Now()
				got, err := readRelayRecord(relay)
				if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
				if tc.want == nil && !bytes.Equal(got, tc.sent) {
					t.Fatal("원문이 바뀜")
				}
				if tc.want == os.ErrDeadlineExceeded && time.Since(start) != relayFirstWait {
					t.Fatalf("대기 시간 = %v", time.Since(start))
				}
			})
		})
	}
}
