package gateman

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// 문서용 주소만 쓴다. 실패 문구에는 주소와 주고받은 내용을 넣지 않는다.
const (
	ipSyncTestA = "192.0.2.1"
	ipSyncTestB = "192.0.2.2"
)

var errIPSyncTest = errors.New("합성 오류")

// ipSyncBook은 시험용 장부다.
type ipSyncBook struct {
	mu       sync.Mutex
	snapshot ipSnapshot
	err      error
}

func newIPSyncBook() *ipSyncBook {
	b := &ipSyncBook{}
	b.set(1)
	return b
}

func (b *ipSyncBook) set(revision int64, entries ...ipEntry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.snapshot = ipSnapshot{Site: "site.example.invalid", Revision: revision, Entries: append([]ipEntry{}, entries...)}
}

func (b *ipSyncBook) fail(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.err = err
}

func (b *ipSyncBook) read(context.Context) (ipSnapshot, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.snapshot, b.err // set은 늘 새 목록으로 바꾸므로 나눠 써도 된다.
}

type (
	ipSyncRead      = func(context.Context) (ipSnapshot, error)
	ipSyncReconcile = func(context.Context, ipSyncRead) error
	ipSyncDial      = func(context.Context) (net.Conn, error)
)

func ipSyncAccept(ctx context.Context, read ipSyncRead) error {
	_, err := read(ctx)
	return err
}

func ipSyncHang(ctx context.Context, _ ipSyncRead) error {
	<-ctx.Done()
	return ctx.Err()
}

// ipSyncPipe는 요청 한 줄마다 answer의 결과를 돌려주는 메모리 연결을 만든다. 빈 답이면 상대가 끊을 때까지 멈춘다.
func ipSyncPipe(answer func(line []byte) string) ipSyncDial {
	return func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			line, err := bufio.NewReader(server).ReadBytes('\n')
			if err != nil {
				return
			}
			if reply := answer(line); reply != "" {
				io.WriteString(server, reply)
				return
			}
			io.Copy(io.Discard, server)
		}()
		return client, nil
	}
}

func ipSyncEcho(line []byte) string {
	var request struct {
		Revision int64 `json:"revision"`
	}
	if json.Unmarshal(line, &request) != nil {
		return "\n"
	}
	return `{"revision":` + strconv.FormatInt(request.Revision, 10) + "}\n"
}

func ipSyncSilent([]byte) string { return "" }

func newIPSyncBench(book *ipSyncBook, dial ipSyncDial, reconcile ipSyncReconcile) *ipSync {
	s := newIPSync("", book.read, nil)
	s.dial, s.reconcile = dial, reconcile
	return s
}

// startIPSync는 run을 시작하고, 멈춘 뒤 끝날 때까지 기다리는 함수를 돌려준다.
func startIPSync(s *ipSync) func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.run(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}

func checkIPSync(t *testing.T, s *ipSync, step string, want [4]uint64) {
	t.Helper()
	var got [4]uint64
	got[0], got[1], got[2], got[3] = s.totals()
	if got != want {
		t.Fatalf("%s: 누계 %v, 기대 %v", step, got, want)
	}
}

// 실제 Unix 소켓으로 전체 목록과 빈 목록을 보낸다.
func TestIPSyncSocket(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "s")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal("합성 소켓을 열 수 없음")
	}
	defer listener.Close()
	lines := make(chan string, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(conn).ReadBytes('\n')
			io.WriteString(conn, ipSyncEcho(line))
			conn.Close()
			lines <- string(line)
		}
	}()

	book := newIPSyncBook()
	book.set(7, ipEntry{IP: ipSyncTestA, Until: 4102444800, WAF: true})
	s := newIPSync(socket, book.read, nil)
	defer startIPSync(s)()

	expect := func(step, want string) {
		t.Helper()
		select {
		case line := <-lines:
			if line != want {
				t.Fatalf("%s: 요청이 계약과 다름", step)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: 요청이 오지 않음", step)
		}
	}
	expect("차단", `{"site":"site.example.invalid","revision":7,"entries":[{"ip":"192.0.2.1","until":4102444800}]}`+"\n")
	book.set(8)
	s.wake()
	expect("해제", `{"site":"site.example.invalid","revision":8,"entries":[]}`+"\n")
}

func TestIPSyncReply(t *testing.T) {
	for _, c := range []struct {
		name, reply string
		want        bool
	}{
		{"일치", "{\"revision\":7}\n", true},
		{"다른 개정", "{\"revision\":8}\n", false},
		{"LF 없음", `{"revision":7}`, false},
		{"CRLF", "{\"revision\":7}\r\n", false},
		{"다른 필드", "{\"revision\":7,\"ok\":true}\n", false},
		{"문자열", "{\"revision\":\"7\"}\n", false},
		{"빈 줄", "\n", false},
		{"너무 긴 응답", strings.Repeat(" ", 4096) + "{\"revision\":7}\n", false},
		{"응답 없음", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newIPSyncBench(newIPSyncBook(), ipSyncPipe(func([]byte) string { return c.reply }), nil)
				ctx, cancel := context.WithTimeout(t.Context(), ipSyncBastionTimeout)
				defer cancel()
				if s.exchange(ctx, []byte("{}\n"), 7) != c.want {
					t.Fatal("응답 판정이 다름")
				}
			})
		})
	}
}

// 바뀐 것이 없으면 1분마다만 보내고, 개정이 그대로인 만료도 다음 확인에서 보낸다.
func TestIPSyncRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		book := newIPSyncBook()
		book.set(1, ipEntry{IP: ipSyncTestA, Until: 100, WAF: true})
		s := newIPSyncBench(book, ipSyncPipe(ipSyncEcho), ipSyncAccept)
		defer startIPSync(s)()
		synctest.Wait()
		checkIPSync(t, s, "시작", [4]uint64{1, 0, 1, 0})

		time.Sleep(59 * time.Second)
		synctest.Wait()
		checkIPSync(t, s, "1분 전", [4]uint64{1, 0, 1, 0})
		time.Sleep(time.Second)
		synctest.Wait()
		checkIPSync(t, s, "1분", [4]uint64{2, 0, 2, 0})

		book.set(1)
		time.Sleep(time.Second)
		synctest.Wait()
		checkIPSync(t, s, "만료", [4]uint64{3, 0, 3, 0})
	})
}

// 몰린 신호는 합치고 Bastion에는 바로 보낸다. WAF는 앞선 호출에서 1초가 지나야 부른다.
func TestIPSyncWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		book := newIPSyncBook()
		s := newIPSyncBench(book, ipSyncPipe(ipSyncEcho), ipSyncAccept)
		defer startIPSync(s)()
		synctest.Wait()

		book.set(2, ipEntry{IP: ipSyncTestA, Until: 100, WAF: true})
		for range 100 {
			s.wake()
		}
		synctest.Wait() // 가짜 시계는 흐르지 않는다.
		checkIPSync(t, s, "신호 직후", [4]uint64{2, 0, 1, 0})
		time.Sleep(time.Second)
		synctest.Wait()
		checkIPSync(t, s, "1초 뒤", [4]uint64{2, 0, 2, 0})
	})
}

// 짧은 차단과 기한 연장만으로는 WAF를 부르지 않는다.
func TestIPSyncWAFTargets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		book := newIPSyncBook()
		s := newIPSyncBench(book, ipSyncPipe(ipSyncEcho), ipSyncAccept)
		defer startIPSync(s)()
		synctest.Wait()

		for i, c := range []struct {
			name    string
			entries []ipEntry
			waf     uint64
		}{
			{"짧은 차단", []ipEntry{{IP: ipSyncTestA, Until: 100}}, 1},
			{"WAF 대상으로 승격", []ipEntry{{IP: ipSyncTestA, Until: 200, WAF: true}}, 2},
			{"기한 연장", []ipEntry{{IP: ipSyncTestA, Until: 300, WAF: true}}, 2},
			{"짧은 차단 추가", []ipEntry{{IP: ipSyncTestA, Until: 300, WAF: true}, {IP: ipSyncTestB, Until: 100}}, 2},
			{"해제", nil, 3},
		} {
			book.set(int64(i+2), c.entries...)
			time.Sleep(time.Second)
			synctest.Wait()
			checkIPSync(t, s, c.name, [4]uint64{uint64(i + 2), 0, c.waf, 0})
		}
	})
}

// 반영 도중 바뀐 목록이나 실패한 반영이 남았을 수 있으면, 목록이 되돌아와도 다시 맞춘다.
func TestIPSyncWAFReturns(t *testing.T) {
	for _, c := range []struct {
		name       string
		err        error
		ok, failed uint64
	}{
		{"세트마다 다른 목록을 반영", nil, 2, 0},
		{"반영 뒤 응답 유실", errIPSyncTest, 1, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				book := newIPSyncBook()
				var mu sync.Mutex
				var remote []string
				calls := 0
				// Bastion이 순간의 목록을 보는지는 실행 순서에 달렸으므로 WAF 누계만 확인한다.
				s := newIPSyncBench(book, ipSyncPipe(ipSyncEcho), func(ctx context.Context, read ipSyncRead) error {
					mu.Lock()
					defer mu.Unlock()
					calls++
					if calls > 1 {
						snapshot, err := read(ctx)
						remote = ipSyncTargets(snapshot)
						return err
					}
					// 첫 호출의 IPv4 세트가 읽는 순간에만 대상이 있고, IPv6 세트가 읽기 전에 해제된다.
					book.set(1, ipEntry{IP: ipSyncTestA, Until: 100, WAF: true})
					snapshot, err := read(ctx)
					if err != nil {
						return err
					}
					remote = ipSyncTargets(snapshot)
					book.set(1)
					if _, err := read(ctx); err != nil {
						return err
					}
					return c.err
				})
				defer startIPSync(s)()
				time.Sleep(time.Second)
				synctest.Wait()

				_, _, ok, failed := s.totals()
				if ok != c.ok || failed != c.failed {
					t.Fatalf("WAF 누계 %d/%d, 기대 %d/%d", ok, failed, c.ok, c.failed)
				}
				mu.Lock()
				defer mu.Unlock()
				if len(remote) != 0 {
					t.Fatal("해제한 대상이 WAF에 남음")
				}
			})
		})
	}
}

// 한쪽이 응답하지 않아도 다른 쪽은 매초 갱신한다.
func TestIPSyncIndependent(t *testing.T) {
	for _, c := range []struct {
		name      string
		answer    func([]byte) string
		reconcile ipSyncReconcile
		want      [4]uint64
	}{
		{"Bastion 멈춤", ipSyncSilent, ipSyncAccept, [4]uint64{0, 0, 5, 0}},
		{"WAF 멈춤", ipSyncEcho, ipSyncHang, [4]uint64{5, 0, 0, 0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				book := newIPSyncBook()
				s := newIPSyncBench(book, ipSyncPipe(c.answer), c.reconcile)
				stop := startIPSync(s)
				for i := range 4 {
					synctest.Wait()
					var entries []ipEntry
					if i%2 == 0 {
						entries = []ipEntry{{IP: ipSyncTestA, Until: 100, WAF: true}}
					}
					book.set(int64(i+2), entries...)
					time.Sleep(time.Second)
				}
				synctest.Wait()
				checkIPSync(t, s, "4초", c.want)
				begin := time.Now()
				stop()
				if time.Since(begin) != 0 {
					t.Fatal("취소가 진행 중인 작업을 바로 끊지 않음")
				}
				checkIPSync(t, s, "취소", c.want)
			})
		})
	}
}

// 실패는 1, 2, 4, 8, 16, 16초 간격으로 다시 시도하고 신호로 앞당기지 않는다.
func TestIPSyncBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		book := newIPSyncBook()
		book.fail(errIPSyncTest)
		s := newIPSyncBench(book, ipSyncPipe(ipSyncEcho), ipSyncAccept)
		defer startIPSync(s)()
		synctest.Wait()
		checkIPSync(t, s, "시작", [4]uint64{0, 1, 0, 1})
		for i, wait := range []time.Duration{1, 2, 4, 8, 16, 16} {
			s.wake()
			time.Sleep(wait*time.Second - time.Millisecond)
			synctest.Wait()
			failed := uint64(i + 1)
			checkIPSync(t, s, "대기 중", [4]uint64{0, failed, 0, failed})
			time.Sleep(time.Millisecond)
			synctest.Wait()
			checkIPSync(t, s, "재시도", [4]uint64{0, failed + 1, 0, failed + 1})
		}
		book.fail(nil)
		time.Sleep(ipSyncMaxBackoff)
		synctest.Wait()
		checkIPSync(t, s, "복구", [4]uint64{1, 7, 1, 7})
	})
}

func checkIPSyncReady(t *testing.T, s *ipSync, step string, ready bool, want [4]uint64) {
	t.Helper()
	var got [4]uint64
	got[0], got[1], got[2], got[3] = s.alarms()
	if now := s.ready(); now != ready || got != want {
		t.Fatalf("%s: 준비 %t, 장기 실패와 복구 %v; 기대 %t, %v", step, now, got, ready, want)
	}
}

// 보내지 않은 확인은 성공 시각을 바꾸지 않는다.
func TestIPSyncIdleKeepsLast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newIPSync("", nil, nil)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := true
		go s.bastion.run(ctx, ipSyncBastionTimeout, false, func(context.Context) ipSyncResult {
			if first {
				first = false
				return ipSyncDone
			}
			return ipSyncIdle
		})
		synctest.Wait()
		if !s.bastion.fresh() || s.ready() {
			t.Fatal("한쪽만 성공했을 때의 판정이 다름")
		}
		time.Sleep(ipSyncStale - time.Millisecond)
		synctest.Wait()
		if !s.bastion.fresh() {
			t.Fatal("3분이 되기 전에 오래된 것으로 봄")
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if s.bastion.fresh() {
			t.Fatal("보내지 않은 확인을 성공으로 봄")
		}
	})
}

// 한쪽만 오래 실패해도 준비되지 않고, 복구하면 저절로 준비된다. 전환은 한 번씩만 센다.
func TestIPSyncReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var broken atomic.Bool
		s := newIPSyncBench(newIPSyncBook(), ipSyncPipe(ipSyncEcho), func(ctx context.Context, read ipSyncRead) error {
			if broken.Load() {
				return errIPSyncTest
			}
			return ipSyncAccept(ctx, read)
		})
		checkIPSyncReady(t, s, "시작 전", false, [4]uint64{})
		defer startIPSync(s)()
		synctest.Wait()
		checkIPSyncReady(t, s, "첫 성공", true, [4]uint64{})

		broken.Store(true)
		time.Sleep(ipSyncStale - time.Millisecond)
		synctest.Wait()
		checkIPSyncReady(t, s, "3분 전", true, [4]uint64{})
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if s.ready() {
			t.Fatal("마지막 성공에서 3분이 지났는데 준비된 것으로 봄")
		}
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		checkIPSyncReady(t, s, "장기 실패", false, [4]uint64{0, 0, 1, 0})

		broken.Store(false)
		time.Sleep(ipSyncMaxBackoff)
		synctest.Wait()
		checkIPSyncReady(t, s, "복구", true, [4]uint64{0, 0, 1, 1})
	})
}

// 장부를 읽지 못해 한 번도 성공하지 못한 경우도 장기 실패로 센다.
func TestIPSyncNeverReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		book := newIPSyncBook()
		book.fail(errIPSyncTest)
		s := newIPSyncBench(book, ipSyncPipe(ipSyncEcho), ipSyncAccept)
		defer startIPSync(s)()
		time.Sleep(ipSyncStale - time.Millisecond)
		synctest.Wait()
		checkIPSyncReady(t, s, "3분 전", false, [4]uint64{})
		time.Sleep(ipSyncMaxBackoff)
		synctest.Wait()
		checkIPSyncReady(t, s, "장기 실패", false, [4]uint64{1, 0, 1, 0})
		book.fail(nil)
		time.Sleep(ipSyncMaxBackoff)
		synctest.Wait()
		checkIPSyncReady(t, s, "복구", true, [4]uint64{1, 1, 1, 1})
	})
}

func TestIPSyncTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newIPSyncBench(newIPSyncBook(), ipSyncPipe(ipSyncSilent), ipSyncHang)
		defer startIPSync(s)()
		time.Sleep(ipSyncBastionTimeout)
		synctest.Wait()
		checkIPSync(t, s, "Bastion 기한", [4]uint64{0, 1, 0, 0})
		time.Sleep(ipSyncWAFTimeout - ipSyncBastionTimeout)
		synctest.Wait()
		if _, _, ok, failed := s.totals(); ok != 0 || failed != 1 {
			t.Fatalf("WAF 누계 %d/%d, 기대 0/1", ok, failed)
		}
	})
}

// 상한을 넘는 목록은 잘라 보내지 않고 실패로 센다.
func TestIPSyncLimit(t *testing.T) {
	for _, c := range []struct {
		name  string
		extra int
		want  ipSyncResult
		dials int64
	}{
		{"상한", 0, ipSyncDone, 1},
		{"상한 초과", 1, ipSyncFailed, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			empty, err := json.Marshal(ipSnapshot{Revision: 1, Entries: []ipEntry{}})
			if err != nil {
				t.Fatal("합성 목록을 만들 수 없음")
			}
			site := strings.Repeat("a", ipSyncMaxLine-len(empty)-1+c.extra)
			read := func(context.Context) (ipSnapshot, error) {
				return ipSnapshot{Site: site, Revision: 1, Entries: []ipEntry{}}, nil
			}
			var dials atomic.Int64
			pipe := ipSyncPipe(ipSyncEcho)
			s := newIPSync("", read, nil)
			s.dial = func(ctx context.Context) (net.Conn, error) {
				dials.Add(1)
				return pipe(ctx)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if s.bastionStep()(ctx) != c.want || dials.Load() != c.dials {
				t.Fatal("상한 판정이 다름")
			}
		})
	}
}
