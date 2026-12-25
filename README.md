# GateMan

`gateman serve`는 외부 진입점 하나를 맡는 역방향 프록시다. [실행 업무](yongol/cli/services/app/Serve.md)에서 설정과 인증서 경로를 확인할 수 있다. 진입점마다 같은 이미지로 별도의 Deployment를 만들고 기본 파드 한 개를 둔다. 설정과 OpenAPI 정책, 인증서는 시작할 때 읽으므로 교체한 뒤에는 파드를 다시 시작해야 한다.

| 진입점 | 외부 연결 | 고정 대상과 인증 |
|---|---|---|
| 통문 전용 | TCP 8443 | 암호문을 그대로 `tongmun.tongmun.svc:8443`에 전달한다. 통문이 클라이언트 인증서를 검증한다. |
| 통문 브라우저 | HTTPS 8444 | `tongmun-https.tongmun.svc:8444`로 TLS를 새로 연결한다. 브라우저 WSS는 같은 출처의 `/ws/{service}`만 허용한다. 로그인·세션·권한 판정은 통문이 한다. |
| 통문 tongctl | WSS 8444 | `GET /ws`에서 API 키를 고정 통문 HTTPS 원본에 전달한다. 통문이 키의 유효성과 구독 권한을 확인한다. |
| 독립 웹사이트 예제 | HTTPS 8444 | `site.example.invalid`에서 `site.site.svc:8443`으로 전달한다. 인증은 사이트가 한다. 프로토콜 전환은 허용하지 않는다. |

브라우저 터널은 외부 Host를 보존해야 한다. GateMan은 TLS 1.3과 HTTP/1.1을 사용하며 원본의 서비스 DNS 이름과 인증서 발급자를 확인한다. 인증 쿠키와 Authorization은 고정 원본으로 전달하고, 내부 신원·전달자 헤더를 제거한다. 목적지가 다른 요청, 중계 순환, 허용하지 않은 업그레이드는 거절한다. 종료 신호를 받으면 열린 연결도 닫는다.

`tongctl`의 WSS는 HTTP/1.1로 정확히 `/ws`에 연결한다. 쿼리, Origin, Cookie를 허용하지 않는다. GateMan은 Authorization 헤더 하나의 Bearer 키 형식만 확인한다. 통문이 거부하면 그 응답을 그대로 돌려준다. 브라우저 경로의 같은 출처 검사와 전용 8443의 기기 인증은 별도로 유지된다. 독립 사이트는 WebSocket 업그레이드를 허용하지 않는다.

외부 전달 경로에서는 Host와 Authorization, WebSocket 핸드셰이크 헤더를 보존하고 응답 캐시를 끈다. 브라우저 경로에서는 Origin과 쿠키도 보존해야 한다. `/ws`로 들어오는 Origin·쿠키를 게이트 앞에서 임의로 제거하면 GateMan이 둘의 유무를 판단할 수 없다. 전용 8443에는 클라이언트 TLS를 중간에서 종료하지 않는 TCP 경로가 필요하다.

## HTTPS 입력 방어

`gateman serve`는 두 HTTPS 진입점에서 쿼리와 본문을 검사한다. 원본으로 전달하기 전에 [Tangdown 사안](yongol/cli/services/policy/Admission.md)으로 XSS·SQL 주입·HTML 태그를 판정한다. 개발용 실행 파일에서도 실제로 거절하며 운영으로 배포하지 않았다. IP 차단이나 hacker 분석으로 확대하지 않는다.

| 검사 대상 | 처리 |
|---|---|
| 쿼리·URL 인코딩 폼 | 이름과 값을 각각 한 번 디코딩해 검사한다. |
| UTF-8 JSON과 JSON 계열·일반 텍스트 | JSON의 키와 문자열 값, 일반 텍스트를 검사한다. 통과한 본문은 읽은 바이트 그대로 전달한다. |
| 일반 본문 | 64 KiB까지 검사한다. 통문의 `/v1/` JSON은 기존 통문 계약에 따라 1 MiB까지 받는다. 길이 미상도 제한을 적용한다. |
| 통문의 `PUT /v1/files/content` | 길이를 명시한 1바이트 이상 1 MiB 이하의 `application/octet-stream` 청크만 본문 검사를 생략하고 스트리밍한다. 쿼리는 검사한다. 독립 사이트의 같은 경로에는 이 예외가 없다. |
| 검사 밖 | 헤더의 인증 정보, 응답, WebSocket 연결 후 프레임과 8443의 mTLS 암호문은 대상에서 제외한다. |

일반 필드에 HTML 태그를 허용하지 않는다. 게시글 HTML은 서비스가 허용 목록에 따라 정제하고 스키마를 다시 검사할 때만 명세로 허용한다. 해당 서비스의 OpenAPI 3.1 작업에서 `requestBody.content.application/json.schema.properties` 아래의 직접 속성에 `type: string`과 `contentMediaType: text/html`을 함께 선언한다. 정확히 일치하는 JSON 속성값만 HTML과 XSS 판정에서 제외한다. SQL 주입 검사는 유지한다. `content`라는 이름에는 특별한 권한이 없다. 정제 여부를 GateMan이 실행 중 확인할 수 없으므로 원본 서비스의 정제 적용을 먼저 점검해야 한다.

입력 위협은 403, 잘못된 입력은 400, 본문 크기 초과는 413, 지원하지 않는 매체나 압축은 415, 검사기 내부 오류는 503으로 거절한다. `a < b`, `a<b` 같은 단순 비교식은 허용한다. 태그로 읽힐 수 있는 복합식과 SQL을 설명하는 글 등 정상 문서도 탐지될 수 있다. 서비스의 출력 문맥별 이스케이프, 바인딩된 SQL 매개변수와 접근 권한 검사를 계속 적용한다.

JSON은 중복 키를 거절하며 중첩 64단계와 문서 전체 키 10,000개까지 검사한다. 요청 본문 검사와 전송에는 작은 본문 64개와 대용량 통문 JSON 2개의 동시 처리 한도를 둔다. 자리가 날 때까지 기다린다. 크기를 이미 아는 업로드에서 서버의 조기 거절 응답을 먼저 받으려면 HTTP/1.1의 `Expect: 100-continue`를 쓸 수 있다. 전송 중 서버가 연결을 먼저 닫으면 클라이언트에는 전송 오류가 보일 수 있다.

### 검사기와 집계

[Coraza v3.9.0](https://github.com/corazawaf/coraza/releases/tag/v3.9.0)과 [OWASP CRS v4.32.0](https://github.com/coreruleset/coreruleset/releases/tag/v4.32.0)은 Apache-2.0이다. 두 위험군만 선별하고 기존 프록시의 버퍼 제한과 스트리밍 예외를 유지하기 위해 Coraza가 의존하는 [libinjection-go v0.3.7](https://github.com/corazawaf/libinjection-go/tree/v0.3.7)을 직접 호출한다. 전체 CRS의 변환·규칙·누적 점수는 적용하지 않는다. HTML 태그 판별은 Go의 [HTML 토크나이저](https://pkg.go.dev/golang.org/x/net/html)를 쓴다. 새 의존성의 BSD 고지는 [NOTICE](NOTICE)에 포함했다.

매분과 정상 종료 때 진입점별 누계만 표준 오류로 쓴다. 요청 본문, 주소, 헤더, 매개변수 이름·값, 탐지 지문은 기록하지 않는다. 재시작하면 0부터 센다.

- `inspected`는 입력 검사 시도, `body_checked`는 본문 검사 완료, `body_skipped`는 스트리밍 예외, `inspection_errors`는 입력 또는 내부 오류 건수다. 본문이 없는 요청은 검사 완료나 생략에 포함하지 않는다.
- `xss`·`sqli`·`html`은 각 탐지 건수다. 한 요청에서 여러 항목이 성립할 수 있다. `blocked`는 입력 검사에서 실제로 전달을 거절한 요청 수이며 형식·크기·지원 범위·내부 오류도 포함한다. 앞선 Host·업그레이드 거절은 이 집계에 들어가지 않는다.
- `observed`는 검사를 통과해 전달을 시도한 횟수다. 이때 경로·메서드·노출 가능한 파라미터를 OpenAPI와 대조한다. `contract_anomalies`는 계약 이상, `decision_errors`는 이 관찰의 판정 오류다. 계약 관찰만으로 차단하지 않는다.

### 로컬 성능 확인

생성한 `artifacts/backend`에서 `(ulimit -v 8000000; GOMAXPROCS=3 timeout 45 go test -run '^$' -bench 'BenchmarkEvaluateInjection$' -benchmem -benchtime=250ms ./pkg/gateman)`으로 재현할 수 있다. i7-14700K 한 번의 합성 측정에서 짧은 한국어 JSON은 약 7.5µs, 32KiB 문자열은 0.30ms, 1MiB보다 1바이트 작은 통문 JSON은 8.24ms가 걸렸다. 요청당 누적 할당량은 각각 약 9.9KB, 377KB, 11.4MB였다. 검사 함수만 측정한 값으로 전송 시간, 여러 요청의 동시 부하, 파드 최대 메모리 사용량은 측정 범위 밖이다.

HTTPS와 전용 mTLS는 각각 동시 연결을 256개까지 수락한다. HTTPS는 웹소켓으로 전환한 연결도 포함한다. 헤더 한도 설정은 32KiB다. 업로드와 장기 연결 전체에 시간제한을 걸지 않으므로 연결이 모두 사용 중이면 다음 연결은 기다린다.

## 임시 IP 차단

기본 예제는 IP 차단을 켜지 않는다. 바스티온을 통과하는 8444 경로에서만 `/etc/gateman/ip.json`을 추가한다. 파일을 읽지 못하거나 설정이 틀리면 기동을 중단한다. 8443 기기 상호 TLS에는 적용하지 않는다. 바스티온에서만 쓰는 실행 방식은 [별도 자료](bastion/)를 참조한다.

| 키 | 필수 값 |
|---|---|
| `site` | `entry.json`의 host와 같은 단일 사이트 |
| `bastionCertSHA256` | 바스티온 전용 클라이언트 인증서 DER의 SHA-256 지문, 소문자 16진수 64자리 |
| `excludedCIDRs` | CloudFront·공유 프록시·터널·바스티온의 전체 중계 대역을 포함하는 비어 있지 않은 CIDR 배열 |
| `wafIPv4`, `wafIPv6` | 각각 사이트 전용 IP Set의 `name`과 `id`를 담은 객체. 두 목록의 이름과 ID는 모두 달라야 한다. |

전용 CA를 `/run/gateman/tls/bastion-ca.crt`에 둔다. 바스티온은 배포 출처와 접속 국가를 확인하고 접속자 주소 헤더를 덮어써야 한다. GateMan은 인증서와 지문을 검증한 연결에서만 `X-GateMan-Viewer-IP` 한 개를 받는다. 포트, 중복, 사설·예약·직접 연결 상대·제외 대역은 403으로 거절하고 차단 단계에 반영하지 않는다. 주소는 원본으로 전달하지 않는다. 운영자가 중계 대역 목록을 최신으로 유지하고 양쪽에 동일하게 설정해야 한다. 공유 NAT 이용자는 같은 차단의 영향을 받는다.

`Admission.md`에서 오류 없이 XSS 또는 SQL 삽입으로 확정해 403으로 막은 요청만 승격한다. HTML 단독, 단순 404, 인증 실패, 명세 관찰 이상은 제외한다. 이후 차단 중인 IP는 429를 받는다. 만료 전 재요청은 단계를 올리거나 기한을 연장하지 않는다. 만료 뒤 새 위반마다 1·2·4·8·16·32·64·128분 순으로 배증한다. **시험 가정**은 한 번에 최대 24시간, 만료 뒤 24시간 동안 재위반이 없으면 이력을 정리하고 1분부터 다시 시작한다는 것이다. 장부 시각은 DB 기준 Unix 초로 소수점을 버린다. 운영 전에 상한과 초기화 기간을 확정해야 한다.

### 장부와 복구

사이트별 전용 PostgreSQL 계정에 [장부 SQL](k8s/gateman-ip.sql)을 관리자가 한 번 적용한다. `psql` 변수 `role`은 기존 전용 계정명으로 지정한다. 파드는 해당 계정과 같은 이름의 스키마만 사용한다. `PGHOST`, `PGDATABASE`, `PGUSER`가 필수이며 비밀값은 Secret으로 주입한다. 원격 연결은 서버 이름을 검증하는 TLS가 필요하다. 전용 계정에 다른 업무 DB 권한을 부여하지 않는다. 집행용 IP는 접근을 제한한 장부와 동기화 목록에만 보관하고 로그와 감사 설정에서 SQL 인자와 헤더를 제외한다.

- 사이트 행을 잠그고 만료와 승격을 한 트랜잭션에 반영한다. 활성 주소 한도는 사이트당 10,000개다. 조회 실패 시 503을 반환한다. 기록 실패나 한도 초과 시 현재 입력은 계속 403으로 거절하지만 새 차단을 보장할 수 없다.
- 처음 기동할 때와 변경 시 전체 목록을 전송하고 주기적으로 다시 대조한다. 바스티온은 1분 단계부터 적용하며, 전용 SSH 전달로 연결된 `/run/gateman/bastion.sock`에 사이트·세대·만료 시각을 포함하는 JSON 한 줄을 보낸다. 같은 세대의 확인을 받아야 성공이다. 별도 외부 관리 포트는 없다.
- WAF는 이번에 확정한 기간이 32분 이상일 때만 등록한다. 잔여 시간과 누적 시간은 쓰지 않는다. IPv4는 /32, IPv6는 /128로 일괄 교체하며 만료되거나 해제된 항목은 제외한다. 갱신 충돌 시 [GetIPSet](https://docs.aws.amazon.com/waf/latest/APIReference/API_GetIPSet.html)으로 새 LockToken을 얻고 장부도 다시 읽는다. 기타 장애는 수신처별로 대기 시간을 늘려 재시도한다. 조기 해제를 위한 외부 명령은 제공하지 않는다.
- WAF IP Set 자체에는 만료 작업이 없다. 모든 동기화 작업이 중단되면 복구 때까지 이전 목록이 남을 수 있다. [UpdateIPSet 전파 지연](https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateIPSet.html) 때문에 API 성공만으로 실제 차단·해제를 확정할 수 없다. 일반 로그에는 주소 없이 거절·차단·추가·오류 누계와 두 동기화의 성공·실패 누계만 더한다.

### 운영 전제

기존 매니페스트에는 장부, SSH 전달, WAF 연결 권한과 송신 경로가 없다. 별도 승인 전에 운영에 적용하지 않는다. 사이트별 Web ACL 규칙은 해당 Host와 전용 IP Set만 결합한다. 타 사이트나 수동 관리 목록을 지정하면 전체 내용이 교체될 수 있다. AWS 기본 자격 증명 체인에서 전용 워크로드 역할을 사용한다. 권한은 `wafv2:GetIPSet`, `wafv2:UpdateIPSet` 두 작업과 `arn:aws:wafv2:us-east-1:<account>:global/ipset/<name>/<id>` 두 리소스로만 제한한다. 범위는 CLOUDFRONT, 리전은 us-east-1이다. 컨테이너에는 시스템 신뢰 루트, 인증과 WAF HTTPS에 필요한 제한된 송신 경로, 전용 DB 연결이 필요하다. 시험에서는 모의 WAF만 사용한다.

## 진입점 격리

- [통문용 구성](k8s/tongmun)은 `gateman` 네임스페이스에 둔다. `gateman-tongmun-policy` ConfigMap의 `tongmun.yaml`에 [통문 명세](../tongmun/yongol/cli/api/openapi.yaml)를 별도로 준비한다.
- [독립 웹사이트 예제](k8s/website)는 `gateman`과 `site` 네임스페이스 및 합성 원본 서비스가 있다고 가정한다. 예제는 GateMan과 원본 접근 정책을 포함한다. 사이트 파드 라벨은 `app.kubernetes.io/name=site`다.
- 각 진입점은 별도의 `gateman-tongmun-tls`, `gateman-website-tls` Secret을 사용한다. 외부 호스트용 서버 인증서와 키, 원본 검증용 CA를 각각 `tls.crt`, `tls.key`, `ca.crt`로 준비한다. 저장소에는 비밀값을 두지 않는다.
- 두 Service 모두 ClusterIP다. 인바운드는 `gateman` 네임스페이스의 `app.kubernetes.io/name=tunnel` 파드만 허용한다. 터널은 포함하지 않는다. 전용 8443은 TCP 그대로 연결해야 한다. 아웃바운드는 DNS와 지정 원본에 한정한다. 기본 구성은 GateMan에 DB 권한을 주지 않는다. 각 토문이 자기 DB 계정과 권한을 유지한다.
- [격리 오버레이](k8s/boundary)는 형제 저장소의 통문 구성에 적용해 원본 NodePort 30843을 없애고 기존 ingress 허용 범위를 교체한다. 내부 PushMan·MDMan은 통문 WSS로 직접 연결한다. 새 토문은 네트워크 허용 목록과 통문 mTLS 권한을 각각 검토한다. FrontMan은 통문에서만 받도록 제한하며 MDMan의 원본 보호는 해당 저장소 정책이 맡는다. 통문 기본 구성을 단독으로 적용하면 NodePort가 다시 노출된다. NetworkPolicy를 집행하는 CNI가 필요하며 같은 파드에 적용되는 다른 허용 정책은 합산된다.

격리 오버레이는 로컬 검증용이다. 적용하면 기존 30843 접속이 끊긴다. `frontman` 네임스페이스가 있어야 하며 통문 쪽의 별도 `k8s/tongmun-https` 오버레이를 적용하면 30845가 열린다. 통문 HTTPS 원본 인증서의 SAN에는 `tongmun-https.tongmun.svc`가 필요하다. 전용 mTLS는 클라이언트가 검증할 통문 인증서의 이름을 그대로 사용한다. 외부 출발지 IP는 전달 헤더로 복원하지 않는다. 등록 IP 검증이나 원본의 IP별 횟수 제한이 이 구성을 통해 그대로 동작한다고 가정해서는 안 된다. 외부 공개 전에는 터널과 인증서, 이미지 공급 경로, 기존 연결 전환 및 정책 집행을 점검해야 한다.

## 단건 검사

이 저장소는 요청 계약 검사와 판정, 메모리 제한 장부, 비동기 검토 대기열을 담고 있다. 같은 상위 폴더에 [hacker](../hacker) 저장소를 둔다. 검토 워커가 의존하는 단건 분석 함수는 그 저장소의 `yongol/cli/custom/pkg/hacker`에 있다. 별도 프로세스를 실행하지 않는다.

`gateman check`는 합성 요청 한 건을 관찰 모드로 검사한다. 실제 통문이나 서버에 연결하지 않는다. 등록된 PC의 Google 로그인과 2단계 인증을 마쳤다고 가정하고 작업 권한과 절대 한도는 각각 `authorized`, `within`으로 받는다. 명세는 `spec`에 YAML 또는 JSON 문자열로 담는다. `target`은 경로와 쿼리다. 선택 항목인 `headers`는 문자열 배열을 값으로 갖는 객체이며 `body`는 문자열이다.

`allowed`는 관찰 모드에서의 통과 여부다. `admit`은 집행한다면 정책이 허용할지, `issue`와 `anomaly`는 계약 이상을 나타낸다. 계약 위반이 있어도 관찰 모드에서 인증·인가와 절대 한도를 만족하면 `allowed`가 참일 수 있다. [요청 판정 정책](yongol/cli/services/policy/Admission.md)에서 계약 지원 범위와 오탐 방지 기준을 확인할 수 있다.

## 생성과 검증

용골 명세를 원본으로 사용한다. 저장소 루트에서 실행한다. `yongl gen`은 기존 출력 폴더를 비우므로 아래 예시는 새 출력 폴더에서만 실행한다. 생성한 코드는 직접 수정하지 않는다.

```sh
ulimit -v 8000000
timeout 60 yongl check yongol &&
test ! -e artifacts &&
timeout 120 yongl gen yongol artifacts &&
(cd artifacts/backend && CGO_ENABLED=0 timeout 120 go build -o ../gateman ./cmd/gateman && timeout 120 go test -race ./...)
timeout 60 docker build --network=none -t gateman:0.1.0 .
for entry in tongmun website boundary; do
  KUBECONFIG=/dev/null timeout 20 kubectl kustomize "k8s/$entry"
done
```

## 합성 시험

위치 인자는 명령 기록이나 프로세스 목록에 노출될 수 있다. 실제 개인정보·인증 정보·원문은 넣지 않는다. `synthetic: true`는 호출자의 표시이며 자료가 합성인지 자동으로 보장하지 않는다.

```sh
ulimit -v 8000000
timeout 10 artifacts/gateman check '{"synthetic":true,"spec":"openapi: 3.1.0\npaths:\n  /demo:\n    get:\n      responses: {}","method":"GET","target":"/demo","authorized":true,"within":true}'
```

성공하면 표준 출력에 `result`를 담은 JSON 한 건을 쓴다. [검사 업무](yongol/cli/services/app/Check.md)에 `limit`, `review`, `retry`를 포함한 모든 필드의 뜻을 적었다. 입력 형식 오류는 종료 코드 1, 위치 인자 누락은 2로 보고한다.
