# 진입점 상태

## tangdown:주제

- 이 문서는 `web` 의 `ReadPage` 이다

## tangdown:참조

- `진입점` 은 `consumer/pkg/gateman` 에서 참조한다
- `response` 는 `tangstd/response` 에서 참조한다

## tangdown:업무

- `ReadPage` 을 한다면
  1. {request: 맥락["request"]} 로 `진입점`.`ReadPage` 해서 {content: 맥락["page"]["content"], policy: 맥락["page"]["policy"]} 에 쓴다
  2. {name: "Content-Security-Policy", value: 맥락["page"]["policy"]} 로 `response`.`Header` 한다
  3. {content: 맥락["page"]["content"], filename: "gateman.html", content-type: "text/html; charset=utf-8", disposition: "inline"} 로 `response`.`File` 한다
