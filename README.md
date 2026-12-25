# GateMan

`gateman serve`는 외부 진입점 하나를 맡는 역방향 프록시다. [실행 업무](yongol/cli/services/app/Serve.md)에서 설정과 인증서 경로를 확인할 수 있다. 진입점마다 같은 이미지로 별도의 Deployment를 만들고 기본 파드 한 개를 둔다. 설정과 OpenAPI 정책, 인증서는 시작할 때 읽으므로 교체한 뒤에는 파드를 다시 시작해야 한다.

| 진입점 | 외부 연결 | 고정 대상과 인증 |
|---|---|---|
| 통문 전용 | TCP 8443 | 암호문을 그대로 `tongmun.tongmun.svc:8443`에 전달한다. 통문이 클라이언트 인증서를 검증한다. |
| 통문 브라우저 | HTTPS 8444 | `tongmun-https.tongmun.svc:8444`로 TLS를 새로 연결한다. 브라우저 WSS는 같은 출처의 `/ws/{service}`만 허용한다. 로그인·세션·권한 판정은 통문이 한다. |
| 독립 웹사이트 예제 | HTTPS 8444 | `site.example.invalid`에서 `site.site.svc:8443`으로 전달한다. 인증은 사이트가 한다. 프로토콜 전환은 허용하지 않는다. |

브라우저 터널은 외부 Host를 보존해야 한다. GateMan은 TLS 1.3과 HTTP/1.1을 사용하며 원본의 서비스 DNS 이름과 인증서 발급자를 확인한다. 인증 쿠키와 Authorization은 고정 원본으로 전달하고, 내부 신원·전달자 헤더를 제거한다. 목적지가 다른 요청, 중계 순환, 허용하지 않은 업그레이드는 거절한다. 업로드와 응답은 스트리밍한다. 종료 신호를 받으면 열린 연결도 닫는다.

HTTPS에서는 경로·메서드·노출 가능한 파라미터를 OpenAPI와 대조한다. Tangdown 이상 판정과 진단별 건수만 메모리에 집계하고 계약 위반으로 차단하지 않는다. 본문, 인증값, 웹소켓 프레임, 전용 mTLS 내부는 검사하지 않는다. 외부로 결과를 발행하거나 프록시 트래픽을 hacker에 보내지 않는다.

매분과 정상 종료 시 표준 오류에 누적 집계를 한 줄 쓴다. `observed`는 원본으로 전달을 시도한 관찰 건수, `contract_anomalies`는 계약 이상 판정 건수, `decision_errors`는 판정 오류 건수다. 원본 전달 전에 거절한 요청은 집계에서 제외한다. 각 파드에서 독립적으로 세며 프로세스를 다시 시작하면 0부터 센다. 출력에는 세 정수와 고정된 항목명만 들어간다.

HTTPS와 전용 mTLS는 각각 동시 연결을 256개까지 수락한다. HTTPS는 웹소켓으로 전환한 연결도 포함한다. 헤더 한도 설정은 32KiB다. 업로드와 장기 연결 전체에 시간제한을 걸지 않으므로 연결이 모두 사용 중이면 다음 연결은 기다린다.

## 진입점 격리

- [통문용 구성](k8s/tongmun)은 `gateman` 네임스페이스에 둔다. `gateman-tongmun-policy` ConfigMap의 `tongmun.yaml`에 [통문 명세](../tongmun/yongol/cli/api/openapi.yaml)를 별도로 준비한다.
- [독립 웹사이트 예제](k8s/website)는 `gateman`과 `site` 네임스페이스 및 합성 원본 서비스가 있다고 가정한다. 예제는 GateMan과 원본 접근 정책을 포함한다. 사이트 파드 라벨은 `app.kubernetes.io/name=site`다.
- 각 진입점은 별도의 `gateman-tongmun-tls`, `gateman-website-tls` Secret을 사용한다. 외부 호스트용 서버 인증서와 키, 원본 검증용 CA를 각각 `tls.crt`, `tls.key`, `ca.crt`로 준비한다. 저장소에는 비밀값을 두지 않는다.
- 두 Service 모두 ClusterIP다. 인바운드는 `gateman` 네임스페이스의 `app.kubernetes.io/name=tunnel` 파드만 허용한다. 터널은 포함하지 않는다. 전용 8443은 TCP 그대로 연결해야 한다. 아웃바운드는 DNS와 지정 원본에 한정한다. GateMan은 DB 권한이 없다. 각 토문이 자기 DB 계정과 권한을 유지한다.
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
