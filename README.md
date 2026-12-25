# GateMan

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
(cd artifacts/backend && timeout 120 go build -o ../gateman ./cmd/gateman && timeout 120 go test -race ./...)
```

## 합성 시험

위치 인자는 명령 기록이나 프로세스 목록에 노출될 수 있다. 실제 개인정보·인증 정보·원문은 넣지 않는다. `synthetic: true`는 호출자의 표시이며 자료가 합성인지 자동으로 보장하지 않는다.

```sh
ulimit -v 8000000
timeout 10 artifacts/gateman check '{"synthetic":true,"spec":"openapi: 3.1.0\npaths:\n  /demo:\n    get:\n      responses: {}","method":"GET","target":"/demo","authorized":true,"within":true}'
```

성공하면 표준 출력에 `result`를 담은 JSON 한 건을 쓴다. [검사 업무](yongol/cli/services/app/Check.md)에 `limit`, `review`, `retry`를 포함한 모든 필드의 뜻을 적었다. 입력 형식 오류는 종료 코드 1, 위치 인자 누락은 2로 보고한다.
