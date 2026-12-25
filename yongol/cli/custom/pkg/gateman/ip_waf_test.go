package gateman

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/wafv2"
	"github.com/aws/aws-sdk-go-v2/service/wafv2/types"
)

func TestIPWAFSessionRenewal(t *testing.T) {
	file := wafSession(filepath.Join(t.TempDir(), "session"))
	for _, test := range []struct {
		token string
		valid bool
		ttl   time.Duration
	}{{"first", true, time.Hour}, {"second", true, time.Hour}, {"expired", false, -time.Second}, {"", false, time.Hour}} {
		data, err := json.Marshal(map[string]any{"Version": 1, "AccessKeyId": "synthetic", "SecretAccessKey": "synthetic", "SessionToken": test.token, "Expiration": time.Now().Add(test.ttl)})
		if err != nil || os.WriteFile(string(file), data, 0600) != nil {
			t.Fatal("fixture")
		}
		c, err := file.Retrieve(t.Context())
		if (err == nil) != test.valid || test.valid && (!c.CanExpire || c.SessionToken != test.token) {
			t.Fatal("unexpected STS result")
		}
	}
}

// 시험 실패 문구에는 주소, 세트 식별자, 원래 오류를 넣지 않는다.

var (
	ipWAFTestV4 = ipSetRef{Name: "synthetic-v4", ID: "synthetic-id-4"}
	ipWAFTestV6 = ipSetRef{Name: "synthetic-v6", ID: "synthetic-id-6"}
)

const ipWAFTestSecret = "synthetic-secret 203.0.113.9"

type fakeIPSet struct {
	set       types.IPSet
	token     int
	noToken   bool
	getErr    error
	updateErr error
	conflicts int    // 남은 충돌 횟수
	onUpdate  func() // 충돌을 돌려주기 직전에 부른다.
	gets      int
	updates   []*wafv2.UpdateIPSetInput
}

type fakeIPWAFClient struct {
	t    *testing.T
	sets map[string]*fakeIPSet
}

func (f *fakeIPWAFClient) find(id, name *string, scope types.Scope) *fakeIPSet {
	f.t.Helper()
	s := f.sets[aws.ToString(id)]
	if s == nil || scope != types.ScopeCloudfront {
		f.t.Fatal("전용 세트나 CLOUDFRONT 범위를 벗어난 호출")
	}
	if want := map[string]string{ipWAFTestV4.ID: ipWAFTestV4.Name, ipWAFTestV6.ID: ipWAFTestV6.Name}; want[*id] != aws.ToString(name) {
		f.t.Fatal("세트 이름과 ID가 짝이 맞지 않는 호출")
	}
	return s
}

func (f *fakeIPWAFClient) GetIPSet(_ context.Context, in *wafv2.GetIPSetInput, _ ...func(*wafv2.Options)) (*wafv2.GetIPSetOutput, error) {
	f.t.Helper()
	s := f.find(in.Id, in.Name, in.Scope)
	s.gets++
	if s.getErr != nil {
		return nil, s.getErr
	}
	set := s.set
	set.Addresses = slices.Clone(s.set.Addresses)
	out := &wafv2.GetIPSetOutput{IPSet: &set}
	if !s.noToken {
		out.LockToken = aws.String(strconv.Itoa(s.token))
	}
	return out, nil
}

func (f *fakeIPWAFClient) UpdateIPSet(_ context.Context, in *wafv2.UpdateIPSetInput, _ ...func(*wafv2.Options)) (*wafv2.UpdateIPSetOutput, error) {
	f.t.Helper()
	s := f.find(in.Id, in.Name, in.Scope)
	s.updates = append(s.updates, in)
	if in.Addresses == nil {
		f.t.Fatal("주소 목록이 nil인 갱신")
	}
	if s.updateErr != nil {
		return nil, s.updateErr
	}
	if s.conflicts > 0 {
		s.conflicts--
		s.token++
		if s.onUpdate != nil {
			s.onUpdate()
		}
	}
	if aws.ToString(in.LockToken) != strconv.Itoa(s.token) {
		return nil, &types.WAFOptimisticLockException{Message: aws.String(ipWAFTestSecret)}
	}
	s.token++
	s.set.Addresses = slices.Clone(in.Addresses)
	s.set.Description = in.Description
	return &wafv2.UpdateIPSetOutput{}, nil
}

func newFakeIPWAF(t *testing.T, v4, v6 []string) (*ipWAF, *fakeIPSet, *fakeIPSet) {
	t.Helper()
	build := func(ref ipSetRef, version types.IPAddressVersion, addresses []string) *fakeIPSet {
		return &fakeIPSet{token: 1, set: types.IPSet{
			Name: aws.String(ref.Name), Id: aws.String(ref.ID), IPAddressVersion: version,
			Addresses: addresses, Description: aws.String("synthetic description"),
		}}
	}
	four := build(ipWAFTestV4, types.IPAddressVersionIpv4, v4)
	six := build(ipWAFTestV6, types.IPAddressVersionIpv6, v6)
	client := &fakeIPWAFClient{t: t, sets: map[string]*fakeIPSet{ipWAFTestV4.ID: four, ipWAFTestV6.ID: six}}
	return &ipWAF{client: client, v4: ipWAFTestV4, v6: ipWAFTestV6}, four, six
}

func fixedIPSnapshot(entries ...ipEntry) func(context.Context) (ipSnapshot, error) {
	return func(context.Context) (ipSnapshot, error) {
		return ipSnapshot{Site: "synthetic", Revision: 1, Entries: append([]ipEntry{}, entries...)}, nil
	}
}

func checkIPWAFError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatal("예상한 오류 종류가 아님")
	}
	for _, secret := range []string{"synthetic", "203.0.113.", "2001:db8"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatal("오류에 입력값이나 원래 오류가 드러남")
		}
	}
}

func TestIPWAFBoundary(t *testing.T) {
	const now = int64(1_800_000_000)
	w, four, six := newFakeIPWAF(t, nil, nil)
	err := w.reconcile(t.Context(), fixedIPSnapshot(
		ipEntry{IP: "203.0.113.16", Until: now + 16*60, WAF: false},
		ipEntry{IP: "203.0.113.32", Until: now + 32*60, WAF: true},
		ipEntry{IP: "203.0.113.33", Until: now + 1, WAF: true}, // 남은 시간이 짧아도 확정 기간이 32분이면 대상이다.
		ipEntry{IP: "2001:db8::16", Until: now + 16*60, WAF: false},
		ipEntry{IP: "2001:db8::32", Until: now + 32*60, WAF: true},
	))
	if err != nil {
		t.Fatal("반영 실패")
	}
	if !slices.Equal(four.set.Addresses, []string{"203.0.113.32/32", "203.0.113.33/32"}) {
		t.Fatal("IPv4 16분·32분 경계가 맞지 않음")
	}
	if !slices.Equal(six.set.Addresses, []string{"2001:db8::32/128"}) {
		t.Fatal("IPv6 16분·32분 경계가 맞지 않음")
	}
}

func TestIPWAFSortsAndDeduplicates(t *testing.T) {
	w, four, _ := newFakeIPWAF(t, nil, nil)
	err := w.reconcile(t.Context(), fixedIPSnapshot(
		ipEntry{IP: "203.0.113.10", WAF: true},
		ipEntry{IP: "203.0.113.9", WAF: true},
		ipEntry{IP: "203.0.113.10", WAF: true},
	))
	if err != nil || len(four.updates) != 1 {
		t.Fatal("전체 갱신이 정확히 한 번이 아님")
	}
	if !slices.Equal(four.updates[0].Addresses, []string{"203.0.113.9/32", "203.0.113.10/32"}) {
		t.Fatal("정렬과 중복 제거가 맞지 않음")
	}
	if aws.ToString(four.updates[0].Description) != "synthetic description" {
		t.Fatal("기존 설명이 유지되지 않음")
	}
}

func TestIPWAFSkipsEqualList(t *testing.T) {
	w, four, six := newFakeIPWAF(t,
		[]string{"203.0.113.10/32", "203.0.113.9/32"},
		[]string{"2001:0db8:0000:0000:0000:0000:0000:0001/128"})
	err := w.reconcile(t.Context(), fixedIPSnapshot(
		ipEntry{IP: "203.0.113.9", WAF: true},
		ipEntry{IP: "203.0.113.10", WAF: true},
		ipEntry{IP: "2001:db8::1", WAF: true},
	))
	if err != nil || len(four.updates) != 0 || len(six.updates) != 0 {
		t.Fatal("순서와 표기만 다른 목록을 갱신함")
	}
}

func TestIPWAFClearsExpired(t *testing.T) {
	w, four, six := newFakeIPWAF(t, []string{"203.0.113.9/32"}, []string{"2001:db8::/64"})
	four.set.Description = aws.String("")
	for range 2 { // 두 번째에는 이미 비어 있어 갱신하지 않는다.
		if err := w.reconcile(t.Context(), fixedIPSnapshot()); err != nil {
			t.Fatal("빈 목록 반영 실패")
		}
	}
	if len(four.updates) != 1 || len(six.updates) != 1 || len(four.set.Addresses) != 0 || len(six.set.Addresses) != 0 {
		t.Fatal("만료된 목록이 한 번에 정리되지 않음")
	}
	if four.updates[0].Description != nil {
		t.Fatal("빈 설명을 그대로 보냄")
	}
}

func TestIPWAFPartialFailure(t *testing.T) {
	outside := errors.New(ipWAFTestSecret)
	cases := []struct {
		name  string
		spoil func(*fakeIPSet)
		want  error
	}{
		{"조회 실패", func(s *fakeIPSet) { s.getErr = outside }, errIPWAFGet},
		{"갱신 실패", func(s *fakeIPSet) { s.updateErr = outside }, errIPWAFUpdate},
		{"이름 불일치", func(s *fakeIPSet) { s.set.Name = aws.String("synthetic-other") }, errIPWAFTarget},
		{"ID 불일치", func(s *fakeIPSet) { s.set.Id = aws.String("synthetic-other") }, errIPWAFTarget},
		{"주소 종류 불일치", func(s *fakeIPSet) { s.set.IPAddressVersion = "synthetic-other" }, errIPWAFTarget},
		{"LockToken 없음", func(s *fakeIPSet) { s.noToken = true }, errIPWAFTarget},
	}
	for _, tc := range cases {
		for _, family := range []string{"IPv4", "IPv6"} {
			t.Run(tc.name+"/"+family, func(t *testing.T) {
				w, bad, good := newFakeIPWAF(t, nil, nil)
				if family == "IPv6" {
					bad, good = good, bad
				}
				tc.spoil(bad)
				err := w.reconcile(t.Context(), fixedIPSnapshot(
					ipEntry{IP: "203.0.113.9", WAF: true},
					ipEntry{IP: "2001:db8::1", WAF: true},
				))
				checkIPWAFError(t, err, tc.want)
				if len(good.set.Addresses) != 1 {
					t.Fatal("다른 쪽 세트를 처리하지 않음")
				}
				if bad.gets != 1 || (tc.want == errIPWAFTarget && len(bad.updates) != 0) {
					t.Fatal("일반 장애를 재시도했거나 다른 세트를 갱신함")
				}
			})
		}
	}
}

func TestIPWAFConflictRecalculates(t *testing.T) {
	w, four, _ := newFakeIPWAF(t, []string{"203.0.113.1/32"}, nil)
	entries := []ipEntry{{IP: "203.0.113.9", WAF: true}}
	four.conflicts = 1
	four.onUpdate = func() {
		four.set.Addresses = []string{"203.0.113.2/32"}
		entries = []ipEntry{{IP: "203.0.113.10", WAF: true}} // 그사이 장부가 바뀌었다.
	}
	err := w.reconcile(t.Context(), func(ctx context.Context) (ipSnapshot, error) {
		return fixedIPSnapshot(entries...)(ctx)
	})
	if err != nil || four.gets != 2 || len(four.updates) != 2 {
		t.Fatal("충돌 뒤 다시 조회해 한 번만 재시도하지 않음")
	}
	if !slices.Equal(four.set.Addresses, []string{"203.0.113.10/32"}) {
		t.Fatal("충돌 뒤 새 장부로 다시 계산하지 않음")
	}
}

func TestIPWAFConflictAlreadyApplied(t *testing.T) {
	w, four, _ := newFakeIPWAF(t, nil, nil)
	four.conflicts = 1
	four.onUpdate = func() { four.set.Addresses = []string{"203.0.113.9/32"} }
	err := w.reconcile(t.Context(), fixedIPSnapshot(ipEntry{IP: "203.0.113.9", WAF: true}))
	if err != nil || len(four.updates) != 1 {
		t.Fatal("다른 쪽이 이미 맞춘 목록을 다시 갱신함")
	}
}

func TestIPWAFConflictLimit(t *testing.T) {
	w, four, six := newFakeIPWAF(t, nil, nil)
	four.conflicts = ipWAFAttempts + 1
	err := w.reconcile(t.Context(), fixedIPSnapshot(
		ipEntry{IP: "203.0.113.9", WAF: true},
		ipEntry{IP: "2001:db8::1", WAF: true},
	))
	checkIPWAFError(t, err, errIPWAFConflict)
	if four.gets != ipWAFAttempts || len(four.updates) != ipWAFAttempts {
		t.Fatal("충돌 재시도 상한이 맞지 않음")
	}
	if len(six.set.Addresses) != 1 {
		t.Fatal("다른 쪽 세트를 처리하지 않음")
	}
}

func TestIPWAFSnapshotFailureKeepsSets(t *testing.T) {
	cases := map[string]func(context.Context) (ipSnapshot, error){
		"읽기 실패": func(context.Context) (ipSnapshot, error) {
			return ipSnapshot{Entries: []ipEntry{}}, errors.New(ipWAFTestSecret)
		},
		"목록 없음":        func(context.Context) (ipSnapshot, error) { return ipSnapshot{}, nil },
		"주소 아님":        fixedIPSnapshot(ipEntry{IP: "synthetic", WAF: true}),
		"IPv4 매핑 IPv6": fixedIPSnapshot(ipEntry{IP: "::ffff:203.0.113.9", WAF: true}),
		"영역 포함":        fixedIPSnapshot(ipEntry{IP: "2001:db8::1%synthetic", WAF: true}),
		"정규화 안 됨":      fixedIPSnapshot(ipEntry{IP: "2001:DB8::1", WAF: true}),
	}
	for name, snapshot := range cases {
		t.Run(name, func(t *testing.T) {
			w, four, six := newFakeIPWAF(t, []string{"203.0.113.9/32"}, []string{"2001:db8::1/128"})
			checkIPWAFError(t, w.reconcile(t.Context(), snapshot), errIPWAFSnapshot)
			if len(four.updates) != 0 || len(six.updates) != 0 {
				t.Fatal("장부를 확인하지 못했는데 세트를 바꿈")
			}
		})
	}
}

func TestIPWAFCanceled(t *testing.T) {
	w, four, six := newFakeIPWAF(t, nil, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	checkIPWAFError(t, w.reconcile(ctx, fixedIPSnapshot()), context.Canceled)
	if four.gets != 0 || six.gets != 0 {
		t.Fatal("취소된 뒤 호출함")
	}
}

func TestIPSetRefJSON(t *testing.T) {
	data, err := json.Marshal(ipSetRef{Name: "a", ID: "b"})
	if err != nil || string(data) != `{"name":"a","id":"b"}` {
		t.Fatal("JSON 필드 이름이 맞지 않음")
	}
}

// isolateAWS는 실제 AWS 환경 변수와 공유 설정 파일을 읽지 않게 하고 합성 자격만 남긴다.
func isolateAWS(t *testing.T, shared string) {
	t.Helper()
	for _, item := range os.Environ() {
		if name, _, _ := strings.Cut(item, "="); strings.HasPrefix(name, "AWS_") {
			t.Setenv(name, "") // 시험이 끝나면 원래 값으로 되돌린다.
			os.Unsetenv(name)
		}
	}
	dir := t.TempDir()
	configFile, credentials := filepath.Join(dir, "config"), filepath.Join(dir, "credentials")
	if os.WriteFile(configFile, []byte(shared), 0o600) != nil || os.WriteFile(credentials, nil, 0o600) != nil {
		t.Fatal("합성 설정 파일을 만들지 못함")
	}
	t.Setenv("AWS_CONFIG_FILE", configFile)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", credentials)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_ACCESS_KEY_ID", "synthetic")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "synthetic")
}

func TestNewIPWAFRejectsRefs(t *testing.T) {
	isolateAWS(t, "")
	for _, refs := range [][2]ipSetRef{
		{{}, ipWAFTestV6},
		{ipWAFTestV4, {}},
		{{Name: "synthetic"}, ipWAFTestV6},
		{{ID: "synthetic"}, ipWAFTestV6},
		{ipWAFTestV4, ipWAFTestV4},
		{ipWAFTestV4, {Name: "synthetic", ID: ipWAFTestV4.ID}},
		{ipWAFTestV4, {Name: ipWAFTestV4.Name, ID: "synthetic"}},
	} {
		_, err := newIPWAF(t.Context(), refs[0], refs[1])
		checkIPWAFError(t, err, errIPWAFConfig)
	}
}

func TestNewIPWAFRejectsCustomEndpoint(t *testing.T) {
	const endpoint = "https://synthetic.invalid"
	for _, name := range []string{"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_WAFV2", "AWS_ENDPOINT_URL_STS", "AWS_ENDPOINT_URL_SSO_OIDC"} {
		t.Run(name, func(t *testing.T) {
			isolateAWS(t, "")
			t.Setenv(name, endpoint)
			_, err := newIPWAF(t.Context(), ipWAFTestV4, ipWAFTestV6)
			checkIPWAFError(t, err, errIPWAFConfig)
		})
	}
	for name, shared := range map[string]string{
		"공유 설정":        "[default]\nendpoint_url = " + endpoint + "\n",
		"공유 설정의 서비스 절": "[default]\nservices = local\n\n[services local]\nwafv2 =\n  endpoint_url = " + endpoint + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			isolateAWS(t, shared)
			_, err := newIPWAF(t.Context(), ipWAFTestV4, ipWAFTestV6)
			checkIPWAFError(t, err, errIPWAFConfig)
		})
	}
}

type ipWAFRoundTrip func(*http.Request) (*http.Response, error)

func (f ipWAFRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// 전송 계층을 바꿔 끼우므로 네트워크를 쓰지 않는다.
func TestNewIPWAFTransport(t *testing.T) {
	for name, status := range map[string]int{"리다이렉트": http.StatusFound, "서버 오류": http.StatusServiceUnavailable} {
		t.Run(name, func(t *testing.T) {
			isolateAWS(t, "")
			t.Setenv("AWS_REGION", "ap-northeast-2")
			t.Setenv("AWS_MAX_ATTEMPTS", "5")
			w, err := newIPWAF(t.Context(), ipWAFTestV4, ipWAFTestV6)
			if err != nil {
				t.Fatal("클라이언트를 만들지 못함")
			}
			options := w.client.(*wafv2.Client).Options()
			if options.Region != "us-east-1" || options.BaseEndpoint != nil || options.ClientLogMode != 0 {
				t.Fatal("리전, 엔드포인트, 로그 설정이 맞지 않음")
			}
			client, ok := options.HTTPClient.(*http.Client)
			if !ok {
				t.Fatal("지정한 HTTP 클라이언트를 쓰지 않음")
			}
			var hosts []string
			client.Transport = ipWAFRoundTrip(func(r *http.Request) (*http.Response, error) {
				if r.Body != nil {
					r.Body.Close()
				}
				hosts = append(hosts, r.URL.Scheme+"://"+r.URL.Host)
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{"Location": {"https://synthetic.invalid/"}},
					Body:       http.NoBody,
					Request:    r,
				}, nil
			})
			checkIPWAFError(t, w.reconcile(t.Context(), fixedIPSnapshot()), errIPWAFGet)
			// 세트마다 한 번씩이다. 리다이렉트를 따라가거나 재시도하면 늘어난다.
			const host = "https://wafv2.us-east-1.amazonaws.com"
			if !slices.Equal(hosts, []string{host, host}) {
				t.Fatal("고정된 AWS 주소로 한 번씩만 요청하지 않음")
			}
		})
	}
}
