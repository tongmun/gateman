# 외부 진입점 실행

외부 진입점 한 곳의 요청을 받아 고정된 원본으로 전달한다. 명령 인자는 받지 않는다.

설정은 `/etc/gateman/entry.json` 에서 읽는다. 다음 네 키만 받는 엄격한 JSON이다.

- `mode`: `tongmun`, `private` 또는 `website`
- `host`: 포트를 뺀 외부 DNS 이름
- `upstream`: 요청을 전달할 고정 HTTPS URL
- `policy`: `tongmun` 또는 `website`. `private`에서는 `tongmun`이고 그 외에는 `mode`와 같아야 하며 `/etc/gateman/<policy>.yaml` 의 OpenAPI 명세를 읽는다.

모드별 대상은 다음과 같다.

- `tongmun`: `host` 는 `jw.tongmun.com`, `upstream` 은 `https://tongmun-https.tongmun.svc:8444` 로 고정한다.
- `website`: 관리자가 정한 서비스로 전달한다. 합성 예제의 `host` 는 `site.example.invalid`, `upstream` 은 `https://site.site.svc:8443` 이다.
- `private`: `host` 는 `bootstrap.tongmun.invalid` 로 고정한다. 목적지·입력 검사·계약은 통문과 같다. 서버 인증서 이름은 `gateman-tongmun.gateman.svc`다. 검증 전용 CA와 인증서 지문을 확인하고 직접 연결의 사설 IP만 사용한다. 전용 PostgreSQL 차단·감사 장부와 원본 TLS를 준비 검사한다. 바스티온·WAF와 8443은 사용하지 않는다.

세 모드 모두 `:8444` 에서 외부 HTTPS를 받는다. `tongmun` 은 별도로 `:8443` 에서 받은 상호 TLS 연결을 종료하지 않고 암호화된 원문 그대로 `tongmun.tongmun.svc:8443` 에 넘긴다.

통문 및 비공개 모드의 8444에서만 HTTP/1.1 WebSocket 업그레이드를 전달한다.

- `tongctl`은 쿼리·Origin·Cookie가 없는 `GET /ws`를 쓴다. Authorization은 Bearer 방식 한 줄만 받는다. 키는 `tmk1_` 뒤에 32바이트를 패딩 없는 base64url 43자 또는 소문자 16진수 64자로 인코딩한 형식이다. GateMan은 형식만 확인하고 실제 키와 권한은 통문이 확인한다.
- 브라우저는 `GET /ws/{service}`와 동일 출처 Origin을 사용한다. 서비스 경로가 통문 명세에 개별 WSS 작업으로 선언된 경우만 허용한다. 기존 8443의 상호 TLS 인증은 이 경로와 독립적이다.

HTTPS 인증서와 키는 `/run/gateman/tls/tls.crt` 와 `/run/gateman/tls/tls.key` 에서 읽는다. 같은 폴더의 `ca.crt` 는 원본 서비스를 검증할 신뢰 루트다.

## 전달 전 입력 검사

외부 HTTPS로 받은 요청은 전달하기 전에 일반 쿼리와 JSON·폼·텍스트 본문을 검사한다. XSS, SQL 삽입, HTML 태그는 기본으로 거부하며 `policy` 의 `Admission` 에 있는 `XSS`, `SQLi`, `HTML` 사안으로 판정한다. `:8443` 에서 암호화된 채로 넘기는 상호 TLS 연결은 내용을 볼 수 없어 검사하지 않는다.

- HTML 필드: 서비스가 허용 목록(allowlist) 방식으로 정제하는 필드만 명세에 선언한다. OpenAPI 3.1의 `application/json` 본문에 직접 선언한 최상위 필드이고 `type: string` 과 `contentMediaType: text/html` 을 직접 적은 경우에만 HTML과 XSS 검사에서 제외한다. SQL 삽입 검사에는 예외가 없다.
- 본문 크기: 64KiB까지 받는다. 통문의 `/v1/` JSON은 1MiB까지 받는다.
- 바이너리: 통문의 `PUT /v1/files/content` 에 보낸 `application/octet-stream` 1바이트~1MiB만 본문을 검사하지 않고 스트리밍한다.
- 전달: 통과한 쿼리와 본문은 정제하거나 고치지 않고 원본 그대로 넘긴다.
- 기록: 입력 원문은 남기지 않는다.

| 거절 사유 | 상태 코드 |
|---|---|
| XSS, SQL 삽입, HTML 태그 탐지 | 403 |
| 잘못된 입력 | 400 |
| 크기 초과 | 413 |
| 지원하지 않는 형식 | 415 |
| 내부 오류 | 503 |

## 통문 계약과 준비

통문은 입력 검사 뒤 `Admission`의 `ContractAllowed` 판정이 성립해야 전달한다. 명세에 등록되지 않은 경로는 404, 메서드는 405, 매체 불일치는 415, 쿼리·필드 위반과 모호한 입력은 400, 내부 판정 실패는 503이다. 독립 웹사이트는 계약 이상을 관찰한다.

일반 본문은 15초, 파일 조각은 읽기 사이 60초로 제한한다. WSS는 양방향 모두 5분간 전송이 없으면 닫는다.

통문은 장부 조회와 바스티온·WAF 첫 동기화 후 8443·8444를 연다. 내부 8081에서 `GET /readyz`가 200이면 준비된 상태다. 장부를 읽지 못하거나 동기화 성공 후 3분이 지나면 503을 반환한다. 복구되면 자동으로 다시 받는다.

## 임시 IP 차단

공개 통문 모드는 `/etc/gateman/ip.json`을 필수로 읽고 8444에 전용 바스티온 상호 TLS를 요구한다. 검증된 주소만 사이트별 PostgreSQL 장부에 대조한다. 차단 중에는 429를 반환하며 기한을 늘리지 않는다. 장부를 읽지 못하면 503을 반환한다. 입력 검사 뒤 `Admission`의 `IPViolation`으로 확정한 위반은 1분부터 배증하고, 바스티온에 동기화한다. `IPWAF`가 이번 기간을 32분 이상으로 판정하면 WAF 전용 목록에도 반영한다.

## tangdown:주제

- 이 문서는 `app` 의 `Serve` 이다

## tangdown:참조

- `도구` 는 `consumer/pkg/gateman` 에서 참조한다

- `서버` 는 `yongol/serve` 에서 참조한다

## tangdown:규칙

- `비공개 설치` 는 `도구`.`LocalWeb` 쓰는 규칙이다

## tangdown:사안

- `내부 화면 사용` 의 경우에
  1. `비공개 설치` 는 일반 규칙이다

## tangdown:업무

- `Serve` 를 한다면
  1. `내부 화면 사용` 이 아니면 `도구`.`Serve` 한다
  2. `내부 화면 사용` 이면 `도구`.`OpenLocal` 한다
  3. `내부 화면 사용` 이면 `서버`.`Run` 한다
  4. `내부 화면 사용` 이면 `도구`.`CloseLocal` 한다
