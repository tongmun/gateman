# 통문용 GateMan 배포 입력

기본 `k8s/tongmun`은 파드 0개이며 외부 송신 규칙이 없다. 실행 중인 배포에 기본 구성을 적용하면 파드가 중지된다. [승인 오버레이](../tongmun-approved/)는 운영자가 별도로 제공할 `site.env`가 없으면 렌더링을 중단한다. 이 저장소는 운영값과 비밀을 포함하지 않는다.

## 빌드·배포 승인에 필요한 비밀이 아닌 값

| 입력 | 확인 기준 |
|---|---|
| `artifacts/ca-certificates.crt` | Docker 빌드에 사용할 승인된 공개 신뢰 루트 PEM 묶음. 개인 키와 내부용 인증서는 제외한다. 출처·버전·해시를 확인한다. |
| `site.env`의 `gatemanImage`, `sshImage` | 서명·출처·버전·KEV 조치 결과를 확인한 레지스트리별 전체 이미지 참조 두 개. 각각 `@sha256` 다이제스트로 고정한다. SSH 이미지에는 UID 65531의 계정 정보와 `/usr/bin/ssh`가 필요하다. |
| `bastionAddress`, `wafAddress`, `stsAddress` | 각 대상에 승인된 고정 IPv4 주소 한 개씩. CIDR·호스트명은 넣지 않는다. SSH 22와 WAF·STS 443에 각각 단일 주소만 허용한다. AWS SDK의 실제 DNS 경로와 일치해야 한다. 동적 주소 환경에서는 송신 경계와 변경 절차가 확정될 때까지 사용하지 않는다. |
| `roleArn` | 전용 웹 신원 역할 ARN. 클러스터 OIDC 발급자, 대상 `sts.amazonaws.com`, 주체 `system:serviceaccount:gateman:gateman-tongmun`으로 신뢰를 제한한다. 허용 작업은 전용 두 IP Set에 대한 `wafv2:GetIPSet`과 `wafv2:UpdateIPSet`뿐이다. |
| ConfigMap `gateman-tongmun-policy` | `tongmun.yaml`과 `ip.json`. 사이트 `jw.tongmun.com`, 바스티온 인증서 지문, 공유 중계 제외 대역, 전용 IPv4·IPv6 IP Set의 이름과 ID가 필요하다. [입력 계약](../../README.md)과 대조한다. |

`site.env`에는 위의 여섯 키만 각각 한 줄에 `이름=값`으로 적는다. 내용은 생성된 ConfigMap에 들어간다. 렌더링만으로 승인 여부와 다이제스트의 유효성은 증명되지 않는다. 입력된 인증서·주소·권한과 렌더링 결과를 공개 전에 대조한다.

## 별도 제공할 Secret과 선행 조건

| 자원 | 필수 항목 |
|---|---|
| `gateman-tongmun-tls` | `tls.crt`, `tls.key`, 통문 원본 CA `ca.crt`, 바스티온 클라이언트 CA `bastion-ca.crt` |
| `gateman-tongmun-db` | 전용 `database`, `username`, `pgpass`, DB 서버 CA `ca.crt`. `postgres.postgres.svc`에 대해 TLS verify-full이 성립하고 [전용 장부](../gateman-ip.sql)가 준비되어야 한다. 기존 DB의 TLS 구성과 인증서는 변경하지 않는다. |
| `gateman-tongmun-sync` | `tm-sync` 전용 개인 키 `key`와 별도 검증한 `tm-bastion` 별칭의 `known_hosts`. SSH 컨테이너만 읽는다. [바스티온](../../bastion/)의 수신 소켓과 연결하며 액세스 토큰·DB 정보·서비스 인증서는 SSH 컨테이너에 주지 않는다. |
| 네트워크·준비 검사 | CNI의 NetworkPolicy 집행과 [원본 격리](../boundary/)가 필요하다. `/readyz`는 kubelet 전용 8081이고 Service와 터널에 노출하지 않는다. 실제 인증서 검증·장부·목록 동기화·WAF 대조가 확인되어야 웹 경로를 승인한다. |
