# 합성 요청 검증

합성 통문 요청 한 건의 검증. 합성 JSON만 받는다. 민감정보나 실서비스의 요청을 입력하지 않는다. 요청을 서버로 전송하지 않는다.

`input` 은 표준입력으로 받는다. UTF-8로 인코딩한 JSON 한 건이며 크기는 1MiB 이하여야 한다. 위치 인자로는 받지 않는다. 이 입력 방식은 용골 1.2.1 개발본을 전제로 한다. JSON에는 다음 값을 담는다.

- `synthetic`: 합성 자료라는 표시. 반드시 `true` 로 적는다.
- `spec`: OpenAPI 3.1 YAML 또는 JSON 문자열
- `method`: 요청 메서드
- `target`: 요청 대상 경로와 쿼리
- `headers`: 요청 헤더
- `body`: 요청 본문
- `authorized`: 요청한 작업의 권한이 있는지
- `within`: 절대 한도 안인지

결과는 `result` 안에 담는다.

- `allowed`: 요청을 허용했는지
- `admit`: 정책이 허용으로 판정했는지
- `issue`: 관측한 계약 진단의 이름
- `anomaly`: 계약 이상을 관찰했는지
- `limit`: 정책의 제한 조건에 해당하는지
- `review`: 별도 검토 조건에 해당하는지
- `retry`: 재시도 안내가 필요한지

## tangdown:주제

- 이 문서는 `app` 의 `Check` 이다

## tangdown:참조

- `도구` 는 `consumer/pkg/gateman` 에서 참조한다
- `응답` 은 `tangstd/response` 에서 참조한다

## tangdown:업무

- `Check` 를 한다면
  1. {input: 맥락["request"]["input"]} 로 `도구`.`CheckRequest` 해서 {result: 맥락["result"]} 에 쓴다
  2. {result: 맥락["result"]} 로 `응답`.`JSON` 한다
