package gateman

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/netip"
	"strings"
)

// ipTrustHeader는 proxyName으로 바꾼 이름이다. 밑줄로 적은 별칭도 같은 헤더로 센다.
const ipTrustHeader = "x-gateman-viewer-ip"

// ipTrustGlobal6 밖의 IPv6는 공개 유니캐스트로 할당되지 않는다.
var ipTrustGlobal6 = netip.MustParsePrefix("2000::/3")

// ipTrustReserved는 netip의 분류로 걸러지지 않는 특수·예약 범위다.
var ipTrustReserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("3fff::/20"),
}

// ipTrust는 바스티온의 클라이언트 인증서 하나만 믿고, 그 연결이 전한 접속자 주소만 받는다.
type ipTrust struct {
	roots       *x509.CertPool
	fingerprint [sha256.Size]byte
	exclusions  []netip.Prefix
}

// newIPTrust는 CA PEM, 인증서 DER의 SHA-256 지문, 접속자가 될 수 없는 중계 주소 범위를 검증한다.
// 오류에는 입력값이나 원래 오류를 담지 않는다.
func newIPTrust(caPEM []byte, fingerprint string, exclusions []string) (*ipTrust, error) {
	t, err := pinnedClient(caPEM, fingerprint)
	if err != nil {
		return nil, err
	}
	return t.exclude(exclusions)
}
func pinnedClient(caPEM []byte, fingerprint string) (*ipTrust, error) {
	t := &ipTrust{roots: x509.NewCertPool()}

	// AppendCertsFromPEM은 잘못된 블록을 조용히 건너뛰므로 직접 읽는다.
	rest := bytes.TrimSpace(caPEM)
	if len(rest) == 0 {
		return nil, errServeTLS
	}
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errServeTLS
		}
		ca, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !ca.BasicConstraintsValid || !ca.IsCA {
			return nil, errServeTLS
		}
		t.roots.AddCert(ca)
		rest = bytes.TrimSpace(next)
	}

	digest, err := hex.DecodeString(fingerprint)
	if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != fingerprint {
		return nil, errServeTLS
	}
	copy(t.fingerprint[:], digest)

	return t, nil
}
func (t *ipTrust) exclude(exclusions []string) (*ipTrust, error) {
	if len(exclusions) == 0 {
		return nil, errServeConfig
	}
	for _, raw := range exclusions {
		prefix, err := netip.ParsePrefix(raw)
		// 접속자 주소는 Unmap한 뒤 대조하므로 IPv4-in-IPv6 범위는 아무것도 막지 못한다.
		if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() || prefix.Bits() == 0 {
			return nil, errServeConfig
		}
		t.exclusions = append(t.exclusions, prefix)
	}
	return t, nil
}

// secure는 CA로 검증되고 지문까지 같은 클라이언트 인증서가 없으면 핸드셰이크를 실패시킨다.
// 세션을 재개할 때도 불리도록 VerifyPeerCertificate가 아니라 VerifyConnection에서 지문을 본다.
func (t *ipTrust) secure(config *tls.Config) {
	config.ClientAuth = tls.RequireAndVerifyClientCert
	config.ClientCAs = t.roots
	config.GetConfigForClient = nil // 연결마다 다른 설정으로 바꿔 검증을 건너뛰지 못하게 한다.
	verify := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if !t.proven(&state) {
			return errServeTLS
		}
		if verify != nil {
			return verify(state)
		}
		return nil
	}
}

// proven은 CA로 검증한 사슬이 있고 그 끝 인증서의 지문이 같은지 본다.
func (t *ipTrust) proven(state *tls.ConnectionState) bool {
	if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return false
	}
	leaf := state.PeerCertificates[0]
	if !leaf.Equal(state.VerifiedChains[0][0]) {
		return false
	}
	digest := sha256.Sum256(leaf.Raw)
	return subtle.ConstantTimeCompare(digest[:], t.fingerprint[:]) == 1
}

// viewer는 검증한 바스티온 연결이 전한 접속자 주소를 정규화해 돌려준다.
// 헤더가 없거나 잘못됐을 때 다른 헤더나 RemoteAddr로 대신하지 않는다.
func (t *ipTrust) viewer(r *http.Request) (netip.Addr, bool) {
	if r.TLS == nil || !r.TLS.HandshakeComplete || !t.proven(r.TLS) {
		return netip.Addr{}, false
	}
	var values []string
	for name, found := range r.Header {
		if proxyName(name) == ipTrustHeader {
			values = append(values, found...)
		}
	}
	if len(values) != 1 {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(values[0])
	if err != nil || strings.Contains(values[0], "%") { // Unmap은 zone을 버리므로 먼저 거절한다.
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || ip == peer.Addr().Unmap() || !t.public(ip) {
		return netip.Addr{}, false
	}
	return ip, true
}

// public은 Unmap한 주소가 공유 중계 주소가 아닌 실제 공개 유니캐스트인지 본다.
func (t *ipTrust) public(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !ipTrustGlobal6.Contains(ip)) {
		return false
	}
	for _, prefixes := range [][]netip.Prefix{ipTrustReserved, t.exclusions} {
		for _, prefix := range prefixes {
			if prefix.Contains(ip) {
				return false
			}
		}
	}
	return true
}
