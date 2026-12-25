# 비공개 설치용 GateMan

공개 통문과 별개로 빈 설치 환경에서만 사용한다. 두 구성은 같은 이름의 Kubernetes 자원을 사용하므로 기존 공개 배포 위에 적용하지 않는다. `mode=private`은 내부 검증 Job 한 곳에만 HTTPS 8444를 제공한다. SSH·AWS·바스티온·기기용 TCP 8443을 사용하지 않는다. 공개 모드의 동기화 조건은 그대로 유지한다.

## 배포 묶음 입력

저장소 밖의 빌드 사본에서 [기본 구성](../tongmun)과 이 디렉터리의 상대 위치를 유지한다. 이 디렉터리에 통문의 실제 OpenAPI를 `tongmun.yaml`로 넣고, `image.env` 한 줄에 `gatemanImage`를 실제 OCI 이미지의 저장소 주소와 매니페스트 digest로 지정한다. 두 파일을 준비하지 않으면 Kustomize 렌더링이 실패한다. 렌더링한 자원 8개를 `apiVersion: v1`, `kind: List`의 `items`로 묶은 결과가 설치 묶음의 `gateman/k8s/init.json`이다. 입력과 출력은 저장소에 넣지 않는다.

오프라인 시험에 사용한 `registry.invalid`는 외부에서 가져올 수 없다. 설치 전에 동일 digest로 이미지를 공급하고 실제 저장소 주소를 지정해야 한다. 이 구성은 인증서·계정·이미지를 발급하거나 배포하지 않는다.

## 준비 조건

- 서버는 `gateman-tongmun.gateman.svc` 인증서를 사용한다. 검증 Job은 `tongmun` 네임스페이스의 `app.kubernetes.io/name=verify-bootstrap`으로 제한한다. 직접 연결과 사설 파드 IP 보존이 필요하다. TLS 1.3과 HTTP/1.1을 사용하며 HTTP Host는 `bootstrap.tongmun.invalid` 하나만 허용한다. 이 이름은 DNS에 등록하지 않는다. 검증 Job은 서비스 주소로 연결하고 TLS 서버 이름과 별도로 Host를 지정한다. GateMan은 이 Host를 통문 원본에도 그대로 전달한다. 전달자·내부 신원 헤더는 거절한다.
- `gateman` 네임스페이스의 `gateman-tongmun-tls` Secret에는 서버 `tls.crt`·`tls.key`, 통문 원본 신뢰용 `ca.crt`, 검증 Job 전용 `verify-ca.crt`와 직접 서명된 공개 인증서 한 장 `verify.crt`가 필요하다. 기동 때 읽은 인증서 DER의 SHA-256 지문을 고정한다. 검증 Job의 개인 키는 공유하지 않는다. 교체 후 파드를 재시작한다.
- PostgreSQL의 `postgres.postgres.svc` 이름 검증 TLS와 별도 계정을 준비한다. `gateman-tongmun-db` Secret은 `database`, `username`, `pgpass`, `ca.crt`를 제공한다. 관리자가 전용 계정 이름을 `role`로 지정해 [차단 장부](../gateman-ip.sql)와 [감사 테이블](audit.sql)을 차례로 준비한다. 기존 공개 장부와 스키마를 공유하지 않는다.
- kubelet 전용 8081의 `GET /readyz`는 차단 장부 조회, 감사 쓰기와 롤백, 인증서 유효 기간, 통문 원본 TLS 연결, 8444 리스너를 확인한다. 기동 시 첫 DB 연결에서 일시적인 네트워크 오류와 PostgreSQL의 접속 준비 중 응답(57P03)만 250ms부터 최대 2초 간격으로 총 12초 이내에 재시도한다. 기한이 지나거나 인증서·인증·설정·권한·스키마 오류가 발생하면 기동을 중단한다. 프로브 실패는 503이며 복구 후 다시 검사한다. 프로브가 원본의 업무 응답이나 검증 Job 개인 키의 소유까지 확인하지는 않는다.

## 감사 범위와 검증

입력 검사에 들어온 요청마다 원본 전달 전에 DB 시각과 판정만 저장한다. `decision=0`은 전달 허용, 나머지는 해당 단계의 거절 코드다. 장부에 쓸 수 없으면 503으로 중단한다. 핸드셰이크와 선행 Host·업그레이드 거절, 원본의 최종 상태는 이 기록에 포함하지 않는다. AuditMan의 `audit.observed` 발행과 독립적인 로컬 증거다. 감사 보존 기간과 조회 권한은 설치 전에 별도로 정한다.

격리 네트워크에서 용골 v11 개발본의 실제 실행 파일, 임시 PostgreSQL, 합성 mTLS 인증서와 모의 TLS 원본을 사용했다. 원본 준비 전후 503→200, 허용 경로 200과 미등록 경로 404, 감사 쓰기 권한을 회수했을 때 준비·요청 모두 503, 복구 후 준비 200을 확인했다. DB는 이 시험에서 격리 Unix 소켓을 썼다. 실제 PG TLS·클러스터 정책·이미지 공급·전체 설치와 운영 개방은 검증하지 않았다.

## tongctl의 고급 설치 전환

`mode=remote`는 설치 후 통문에 Google 관리자 인증 설정이 적용된 경우에만 `tongctl`이 선택한다. 이 구성은 파드 안의 `127.0.0.1:8444`에서만 요청을 받는다. 기존 서비스의 주소나 NetworkPolicy를 열지 않는다. kubelet은 8081의 `/readyz`를 사용한다.

- 사용자 도메인은 HTTP의 Host로 검사한다. TLS 서버 이름은 계속 `gateman-tongmun.gateman.svc`다. 통문 원본의 TLS와 OpenAPI 정책은 그대로 사용한다.
- `gateman-remote-client` Secret은 SSH 중계 워커 전용이다. GateMan은 `gateman-remote` ConfigMap의 공개 인증서와 전용 CA만 사용한다. 검증 Job의 개인 키나 중계용 개인 키를 GateMan에 넣지 않는다.
- 릴레이의 mTLS 지문과 루프백 연결을 확인한 뒤 `X-GateMan-Viewer-IP` 한 개로 공인 접속자 주소를 확인한다. PostgreSQL 주소 차단 장부와 감사는 사용한다. 이 모드는 AWS WAF 동적 차단 목록 동기화와 기기용 8443 중계를 제공하지 않는다.
- 비공개로 돌아갈 때는 릴레이를 멈추고 기존 `gateman-tongmun` 설정과 프로브를 복원한다. 재전환할 때 기존 인증 자료를 검증하며 덮어쓰지 않는다.

## 내부 상태 화면

통문에서 `GET /gateman/`을 `http://gateman.gateman.svc:8080`으로 전달한다. 통문의 송신 정책과 서비스 등록 및 RoleMan의 `route/gateman`에 `ReadPage` 권한이 필요하다. 8080은 통문 파드에서만 접근해야 한다. NetworkPolicy를 집행하는 환경에서만 사용하고 외부 Ingress와 직접 연결하지 않는다. `mode=remote`로 전환하면 8080 리스너가 열리지 않는다.
