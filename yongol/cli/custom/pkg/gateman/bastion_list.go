package gateman

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	bastionListMaxBytes   = 1 << 20 // 끝의 LF 포함
	bastionListMaxEntries = 10000
	bastionListTimeout    = 5 * time.Second
)

// 입력 내용이 오류로 새지 않도록 거부 사유는 하나로 통일한다.
var errBastionList = errors.New("bastion list rejected")

// bastionListState는 저장한 뒤 바꾸지 않는다.
type bastionListState struct {
	revision uint64
	entries  map[netip.Addr]int64
	ready    bool
}

type bastionList struct {
	path     string
	allowed  func(netip.Addr) bool
	mu       sync.Mutex // 갱신과 영속화를 직렬화한다.
	state    atomic.Pointer[bastionListState]
	lastSync atomic.Pointer[time.Time]
}

// 디스크 복구만으로는 마지막 동기화의 신선도를 증명할 수 없다.
func (b *bastionList) fresh(now time.Time) bool {
	at := b.lastSync.Load()
	return at != nil && now.Sub(*at) >= 0 && now.Sub(*at) < 3*ipSyncRefresh
}

// newBastionList는 저장된 목록을 복구한다. 파일이 없으면 unready로 시작하고,
// 파일이 손상되었으면 오류를 돌려준다.
func newBastionList(path string, allowed func(netip.Addr) bool) (*bastionList, error) {
	if path == "" || allowed == nil {
		return nil, errors.New("bastion list: path and allowed are required")
	}
	b := &bastionList{path: path, allowed: allowed}
	b.state.Store(&bastionListState{})

	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, fmt.Errorf("bastion list: stat: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("bastion list: file type or permission is unsafe")
	}
	revision, entries, err := b.load()
	if err != nil {
		return nil, fmt.Errorf("bastion list: load: %w", err)
	}
	b.state.Store(&bastionListState{revision: revision, entries: entries, ready: true})
	return b, nil
}

// blocked는 목록이 준비되지 않았으면 (true, false)를 돌려준다.
func (b *bastionList) blocked(ip netip.Addr, now int64) (blocked, ready bool) {
	st := b.state.Load()
	if !st.ready {
		return true, false
	}
	if !ip.IsValid() {
		return true, true
	}
	until, ok := st.entries[ip.Unmap().WithZone("")]
	return ok && now < until, true
}

// syncOne은 연결 하나에서 요청 하나를 처리하고 연결을 닫는다.
// 성공했을 때만 응답한다.
func (b *bastionList) syncOne(conn net.Conn) {
	defer conn.Close()

	if err := conn.SetReadDeadline(time.Now().Add(bastionListTimeout)); err != nil {
		return
	}
	r := bufio.NewReader(io.LimitReader(conn, bastionListMaxBytes))
	line, err := r.ReadBytes('\n')
	if err != nil || r.Buffered() != 0 {
		return
	}
	revision, entries, err := b.parse(line)
	if err != nil {
		return
	}
	if err := b.apply(line, revision, entries); err != nil {
		return
	}
	now := time.Now()
	b.lastSync.Store(&now)
	if err := conn.SetWriteDeadline(time.Now().Add(bastionListTimeout)); err != nil {
		return
	}
	_, _ = fmt.Fprintf(conn, "{\"revision\":%d}\n", revision)
}

func (b *bastionList) apply(line []byte, revision uint64, entries map[netip.Addr]int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	cur := b.state.Load()
	if revision < cur.revision {
		return errBastionList
	}
	same := revision == cur.revision
	if same && !bastionReplay(cur.entries, entries, time.Now().Unix()) {
		return errBastionList
	}
	if same && cur.ready && len(entries) == len(cur.entries) {
		return nil
	}

	renamed, err := b.persist(line)
	if !renamed {
		b.state.Store(&bastionListState{revision: cur.revision, entries: cur.entries})
		return err
	}
	// 교체 뒤 디렉토리 sync가 실패하면 세대는 올리되 unready로 둔다.
	// 같은 내용을 다시 보내면 영속화를 재시도한다.
	b.state.Store(&bastionListState{revision: revision, entries: entries, ready: err == nil})
	return err
}

// GateMan은 장부 개정 없이도 이미 만료된 행을 다음 전체 목록에서 뺀다.
func bastionReplay(old, next map[netip.Addr]int64, now int64) bool {
	for ip, until := range next {
		if old[ip] != until {
			return false
		}
	}
	for ip, until := range old {
		if _, still := next[ip]; !still && until > now {
			return false
		}
	}
	return true
}

func (b *bastionList) load() (uint64, map[netip.Addr]int64, error) {
	f, err := os.Open(b.path)
	if err != nil {
		return 0, nil, err
	}
	defer f.Close()

	line, err := io.ReadAll(io.LimitReader(f, bastionListMaxBytes+1))
	if err != nil {
		return 0, nil, err
	}
	revision, entries, err := b.parse(line)
	if err != nil {
		return 0, nil, err
	}
	// 직전 실행이 디렉토리 sync 전에 끝났을 수 있으므로 여기서 확정한다.
	if err := bastionSyncDir(filepath.Dir(b.path)); err != nil {
		return 0, nil, err
	}
	return revision, entries, nil
}

// persist는 고정된 임시 이름을 덮어써서 실패해도 임시 파일이 쌓이지 않게 한다.
func (b *bastionList) persist(line []byte) (renamed bool, err error) {
	tmp := b.path + ".tmp"
	if err := bastionWriteFile(tmp, line); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, b.path); err != nil {
		return false, err
	}
	return true, bastionSyncDir(filepath.Dir(b.path))
}

func bastionWriteFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.Write(data)
	}
	return errors.Join(err, f.Sync(), f.Close())
}

func bastionSyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// parse는 LF로 끝나는 한 줄을 엄격하게 검사한다.
func (b *bastionList) parse(line []byte) (uint64, map[netip.Addr]int64, error) {
	if len(line) == 0 || len(line) > bastionListMaxBytes {
		return 0, nil, errBastionList
	}
	if bytes.IndexByte(line, '\n') != len(line)-1 {
		return 0, nil, errBastionList
	}

	var revision uint64
	var entries map[netip.Addr]int64
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	err := bastionObject(dec, 3, func(key string) (err error) {
		switch key {
		case "site":
			err = bastionSite(dec)
		case "revision":
			revision, err = bastionRevision(dec)
		case "entries":
			entries, err = b.parseEntries(dec)
		default:
			err = errBastionList
		}
		return err
	})
	if err != nil {
		return 0, nil, errBastionList
	}
	if _, err := dec.Token(); err != io.EOF {
		return 0, nil, errBastionList
	}
	return revision, entries, nil
}

func (b *bastionList) parseEntries(dec *json.Decoder) (map[netip.Addr]int64, error) {
	if err := bastionDelim(dec, '['); err != nil {
		return nil, err
	}
	entries := make(map[netip.Addr]int64)
	for dec.More() {
		if len(entries) >= bastionListMaxEntries {
			return nil, errBastionList
		}
		ip, until, err := b.parseEntry(dec)
		if err != nil {
			return nil, err
		}
		if _, dup := entries[ip]; dup {
			return nil, errBastionList
		}
		entries[ip] = until
	}
	return entries, bastionDelim(dec, ']')
}

func (b *bastionList) parseEntry(dec *json.Decoder) (netip.Addr, int64, error) {
	var ip netip.Addr
	var until int64
	err := bastionObject(dec, 2, func(key string) (err error) {
		switch key {
		case "ip":
			ip, err = b.parseIP(dec)
		case "until":
			until, err = bastionUntil(dec)
		default:
			err = errBastionList
		}
		return err
	})
	return ip, until, err
}

// parseIP는 정규 표기이며 zone과 IPv4-mapped 형식이 아닌 허용 주소만 받는다.
func (b *bastionList) parseIP(dec *json.Decoder) (netip.Addr, error) {
	s, err := bastionString(dec)
	if err != nil {
		return netip.Addr{}, err
	}
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.String() != s {
		return netip.Addr{}, errBastionList
	}
	if !b.allowed(ip) {
		return netip.Addr{}, errBastionList
	}
	return ip, nil
}

// bastionObject는 중복 없는 키가 정확히 want개인 객체를 읽는다.
// 알 수 없는 키는 field가 거부한다.
func bastionObject(dec *json.Decoder, want int, field func(key string) error) error {
	if err := bastionDelim(dec, '{'); err != nil {
		return err
	}
	seen := make(map[string]bool, want)
	for dec.More() {
		key, err := bastionString(dec)
		if err != nil || seen[key] {
			return errBastionList
		}
		seen[key] = true
		if err := field(key); err != nil {
			return err
		}
	}
	if len(seen) != want {
		return errBastionList
	}
	return bastionDelim(dec, '}')
}

func bastionDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return errBastionList
	}
	if got, ok := tok.(json.Delim); !ok || got != want {
		return errBastionList
	}
	return nil
}

func bastionString(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", errBastionList
	}
	s, ok := tok.(string)
	if !ok {
		return "", errBastionList
	}
	return s, nil
}

func bastionNumber(dec *json.Decoder) (json.Number, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", errBastionList
	}
	n, ok := tok.(json.Number)
	if !ok {
		return "", errBastionList
	}
	return n, nil
}

func bastionSite(dec *json.Decoder) error {
	site, err := bastionString(dec)
	if err != nil || site != serveTongmunHost {
		return errBastionList
	}
	return nil
}

func bastionRevision(dec *json.Decoder) (uint64, error) {
	n, err := bastionNumber(dec)
	if err != nil {
		return 0, err
	}
	revision, err := strconv.ParseUint(n.String(), 10, 63)
	if err != nil || revision == 0 || revision == 1<<63-1 {
		return 0, errBastionList
	}
	return revision, nil
}

func bastionUntil(dec *json.Decoder) (int64, error) {
	n, err := bastionNumber(dec)
	if err != nil {
		return 0, err
	}
	until, err := n.Int64()
	// 합성 정책 상한 24시간과 두 시스템 간 시계 오차 5초. 수신 시각을 더해 만료를 늦추지 않는다.
	if err != nil || until <= 0 || until > time.Now().Unix()+86400+5 {
		return 0, errBastionList
	}
	return until, nil
}
