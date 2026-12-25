# 외부 진입점 실행

외부 진입점 한 곳의 요청을 받아 고정된 원본으로 전달한다. 명령 인자는 받지 않는다.

설정은 `/etc/gateman/entry.json` 에서 읽는다. 다음 네 키만 받는 엄격한 JSON이다.

- `mode`: `tongmun` 또는 `website`
- `host`: 포트를 뺀 외부 DNS 이름
- `upstream`: 요청을 전달할 고정 HTTPS URL
- `policy`: `tongmun` 또는 `website`. `mode` 와 같아야 하며 `/etc/gateman/<policy>.yaml` 의 OpenAPI 명세를 읽는다.

모드별 대상은 다음과 같다.

- `tongmun`: `host` 는 `tm.parkjunwoo.com`, `upstream` 은 `https://tongmun-https.tongmun.svc:8444` 로 고정한다.
- `website`: 관리자가 정한 서비스로 전달한다. 합성 예제의 `host` 는 `site.example.invalid`, `upstream` 은 `https://site.site.svc:8443` 이다.

두 모드 모두 `:8444` 에서 외부 HTTPS를 받는다. `tongmun` 은 별도로 `:8443` 에서 받은 상호 TLS 연결을 종료하지 않고 암호화된 원문 그대로 `tongmun.tongmun.svc:8443` 에 넘긴다.

HTTPS 인증서와 키는 `/run/gateman/tls/tls.crt` 와 `/run/gateman/tls/tls.key` 에서 읽는다. 같은 폴더의 `ca.crt` 는 원본 서비스를 검증할 신뢰 루트다.

## tangdown:주제

- 이 문서는 `app` 의 `Serve` 이다

## tangdown:참조

- `도구` 는 `consumer/pkg/gateman` 에서 참조한다

## tangdown:업무

- `Serve` 를 한다면
  1. `도구`.`Serve` 한다
