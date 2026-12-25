package gateman

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/wafv2"
	"github.com/aws/aws-sdk-go-v2/service/wafv2/types"
	"github.com/aws/smithy-go/logging"
)

const (
	ipWAFRegion   = "us-east-1" // CLOUDFRONT 범위는 이 리전에서만 다룬다.
	ipWAFTimeout  = 10 * time.Second
	ipWAFAttempts = 3 // LockToken 충돌 때 처음부터 다시 계산하는 횟수의 상한. 첫 시도를 포함한다.
)

// 오류에는 IP, IP Set 식별자, 원래 오류를 담지 않는다.
var (
	errIPWAFConfig   = errors.New("gateman: WAF 설정 오류")
	errIPWAFSnapshot = errors.New("gateman: WAF에 반영할 차단 목록을 읽지 못함")
	errIPWAFGet      = errors.New("gateman: WAF 목록 조회 실패")
	errIPWAFTarget   = errors.New("gateman: WAF 목록이 지정한 전용 세트와 다름")
	errIPWAFUpdate   = errors.New("gateman: WAF 목록 갱신 실패")
	errIPWAFConflict = errors.New("gateman: WAF 목록 갱신 충돌이 계속됨")
)

// ipSetRef는 GateMan 전용 IP Set 하나를 가리킨다.
type ipSetRef struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

// ipWAFClient는 허용한 API 두 개만 드러낸다.
type ipWAFClient interface {
	GetIPSet(context.Context, *wafv2.GetIPSetInput, ...func(*wafv2.Options)) (*wafv2.GetIPSetOutput, error)
	UpdateIPSet(context.Context, *wafv2.UpdateIPSetInput, ...func(*wafv2.Options)) (*wafv2.UpdateIPSetOutput, error)
}

type ipWAF struct {
	client ipWAFClient
	v4, v6 ipSetRef
}

// projected Secret의 원자적 교체를 매 요청에 반영한다. 읽기 오류나 만료 시 다른 신원으로 전환하지 않는다.
type wafSession string

func (file wafSession) Retrieve(ctx context.Context) (aws.Credentials, error) {
	var v struct {
		Version                                    int
		AccessKeyId, SecretAccessKey, SessionToken string
		Expiration                                 time.Time
	}
	raw, err := os.ReadFile(string(file))
	if err != nil || ctx.Err() != nil || len(raw) > 65536 || json.Unmarshal(raw, &v) != nil || v.Version != 1 ||
		v.AccessKeyId == "" || v.SecretAccessKey == "" || v.SessionToken == "" || !time.Now().Before(v.Expiration) {
		return aws.Credentials{}, errIPWAFConfig
	}
	return aws.Credentials{AccessKeyID: v.AccessKeyId, SecretAccessKey: v.SecretAccessKey, SessionToken: v.SessionToken, CanExpire: true, Expires: v.Expiration, Source: "projected STS"}, nil
}

// newIPWAF는 전용 세션 마운트가 없을 때 기존 자격 체인을 유지한다.
// 환경 변수나 공유 설정으로 엔드포인트를 바꿔 두었으면 무시하지 않고 거절한다.
func newIPWAF(ctx context.Context, v4, v6 ipSetRef) (*ipWAF, error) {
	if v4.Name == "" || v4.ID == "" || v6.Name == "" || v6.ID == "" || v4.Name == v6.Name || v4.ID == v6.ID {
		return nil, errIPWAFConfig
	}
	// 재시도, 로그, 리다이렉트 설정은 자격 체인이 쓰는 클라이언트에도 적용된다.
	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(ipWAFRegion),
		config.WithHTTPClient(newIPWAFHTTPClient()),
		config.WithRetryer(func() aws.Retryer { return aws.NopRetryer{} }),
		config.WithLogger(logging.Nop{}),
	)
	if err != nil || ipWAFCustomEndpoint(ctx, cfg) {
		return nil, errIPWAFConfig
	}
	const dir = "/run/gateman/waf-session"
	if _, err := os.Lstat(dir); err == nil {
		cfg.Credentials = wafSession(dir + "/session")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errIPWAFConfig
	}
	client := wafv2.NewFromConfig(cfg, func(o *wafv2.Options) {
		o.Region = ipWAFRegion
		o.BaseEndpoint = nil
		o.ClientLogMode = 0
		o.Logger = logging.Nop{}
		// 일반 장애의 재시도는 호출하는 worker가 맡는다. 0이어야 AWS_MAX_ATTEMPTS가 Retryer를 덮지 않는다.
		o.Retryer = aws.NopRetryer{}
		o.RetryMaxAttempts = 0
	})
	return &ipWAF{client: client, v4: v4, v6: v6}, nil
}

// newIPWAFHTTPClient는 프록시를 거치지 않고 리다이렉트를 따라가지 않는다. SDK는 3xx 응답을 오류로 처리한다.
func newIPWAFHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: ipWAFTimeout,
			ForceAttemptHTTP2:   true,
			IdleConnTimeout:     time.Minute,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       ipWAFTimeout,
	}
}

// ipWAFCustomEndpoint는 WAF와 자격 체인이 쓰는 서비스에 사용자 지정 엔드포인트가 있는지 확인한다.
func ipWAFCustomEndpoint(ctx context.Context, cfg aws.Config) bool {
	if cfg.BaseEndpoint != nil {
		return true
	}
	for _, source := range cfg.ConfigSources {
		provider, ok := source.(interface {
			GetServiceBaseEndpoint(context.Context, string) (string, bool, error)
		})
		if !ok {
			continue
		}
		for _, service := range []string{"WAFV2", "STS", "SSO", "SSO OIDC", "Signin"} {
			if _, found, err := provider.GetServiceBaseEndpoint(ctx, service); found || err != nil {
				return true
			}
		}
	}
	return false
}

// reconcile은 두 전용 세트를 snapshot의 장기 차단 목록과 맞춘다. 한쪽이 실패해도 다른 쪽을 처리한다.
// 만료 판정은 snapshot이 맡는다. 목록에서 빠진 IP는 세트에서도 빠진다.
func (w *ipWAF) reconcile(ctx context.Context, snapshot func(context.Context) (ipSnapshot, error)) error {
	var failures []error
	if err := w.reconcileSet(ctx, w.v4, types.IPAddressVersionIpv4, snapshot); err != nil {
		failures = append(failures, fmt.Errorf("IPv4: %w", err))
	}
	if err := w.reconcileSet(ctx, w.v6, types.IPAddressVersionIpv6, snapshot); err != nil {
		failures = append(failures, fmt.Errorf("IPv6: %w", err))
	}
	return errors.Join(failures...)
}

func (w *ipWAF) reconcileSet(ctx context.Context, ref ipSetRef, version types.IPAddressVersion, snapshot func(context.Context) (ipSnapshot, error)) error {
	for range ipWAFAttempts {
		if err := ctx.Err(); err != nil {
			return err
		}
		got, err := w.client.GetIPSet(ctx, &wafv2.GetIPSetInput{
			Id:    aws.String(ref.ID),
			Name:  aws.String(ref.Name),
			Scope: types.ScopeCloudfront,
		})
		if err != nil || got == nil {
			return errIPWAFGet
		}
		set := got.IPSet
		if set == nil || aws.ToString(set.Name) != ref.Name || aws.ToString(set.Id) != ref.ID ||
			set.IPAddressVersion != version || aws.ToString(got.LockToken) == "" {
			return errIPWAFTarget
		}

		// 조회한 뒤에 장부를 읽어야 LockToken이 가리키는 목록보다 오래된 장부로 덮어쓰지 않는다.
		current, err := snapshot(ctx)
		if err != nil {
			return errIPWAFSnapshot
		}
		wanted, err := ipWAFPrefixes(current, version)
		if err != nil {
			return err
		}
		if ipWAFMatches(set.Addresses, wanted) {
			return nil
		}

		addresses := make([]string, 0, len(wanted)) // 빈 목록도 nil이 아니어야 SDK가 받는다.
		for _, prefix := range wanted {
			addresses = append(addresses, prefix.String())
		}
		description := set.Description
		if aws.ToString(description) == "" {
			description = nil // API는 빈 설명을 받지 않는다.
		}
		_, err = w.client.UpdateIPSet(ctx, &wafv2.UpdateIPSetInput{
			Addresses:   addresses,
			Description: description,
			Id:          aws.String(ref.ID),
			LockToken:   got.LockToken,
			Name:        aws.String(ref.Name),
			Scope:       types.ScopeCloudfront,
		})
		if err == nil {
			return nil
		}
		var conflict *types.WAFOptimisticLockException
		if !errors.As(err, &conflict) {
			return errIPWAFUpdate
		}
	}
	return errIPWAFConflict
}

// ipWAFPrefixes는 WAF 대상만 골라 단일 주소 대역으로 바꾸고 정렬해 중복을 없앤다.
// 목록이 없거나 정규화되지 않은 주소가 있으면 일부만 반영하지 않고 거절한다.
func ipWAFPrefixes(snapshot ipSnapshot, version types.IPAddressVersion) ([]netip.Prefix, error) {
	if snapshot.Entries == nil {
		return nil, errIPWAFSnapshot
	}
	var prefixes []netip.Prefix
	for _, entry := range snapshot.Entries {
		if !entry.WAF {
			continue
		}
		addr, err := netip.ParseAddr(entry.IP)
		if err != nil || addr.Is4In6() || addr.Zone() != "" || addr.String() != entry.IP {
			return nil, errIPWAFSnapshot
		}
		if addr.Is4() == (version == types.IPAddressVersionIpv4) {
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return sortIPWAFPrefixes(prefixes), nil
}

// ipWAFMatches는 순서와 IPv6 표기 차이를 무시하고 비교한다. 읽을 수 없는 항목이 있으면 다른 목록으로 본다.
func ipWAFMatches(addresses []string, wanted []netip.Prefix) bool {
	prefixes := make([]netip.Prefix, 0, len(addresses))
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address)
		if err != nil {
			return false
		}
		prefixes = append(prefixes, prefix)
	}
	return slices.Equal(sortIPWAFPrefixes(prefixes), wanted)
}

func sortIPWAFPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
	})
	return slices.Compact(prefixes)
}
