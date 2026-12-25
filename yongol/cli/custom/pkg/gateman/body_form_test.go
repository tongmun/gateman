package gateman

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const bodyFormSpec = `openapi: 3.1.0
info:
  title: Synthetic
  version: 1.0.0
paths:
  /closed:
    post:
      requestBody:
        required: true
        content:
          application/x-www-form-urlencoded:
            schema:
              $ref: '#/components/schemas/Closed'
  /open:
    post:
      requestBody:
        content:
          application/x-www-form-urlencoded:
            schema:
              type: object
              properties:
                title: {type: string}
  /typed:
    post:
      requestBody:
        content:
          application/x-www-form-urlencoded:
            schema:
              type: object
              additionalProperties: {type: integer}
  /text:
    post:
      requestBody:
        required: true
        content:
          text/plain:
            schema:
              type: string
              minLength: 2
              maxLength: 4
              pattern: '^[a-z가-힣]+$'
  /both:
    post:
      requestBody:
        content:
          application/json:
            schema: {type: object, required: [title]}
          application/x-www-form-urlencoded:
            schema: {type: object, required: [title]}
components:
  schemas:
    Closed:
      type: object
      description: 합성 양식
      required: [title]
      additionalProperties: false
      properties:
        title: {type: string, minLength: 1, maxLength: 5}
        count: {type: integer, minimum: 1, maximum: 9}
        ratio: {type: number, maximum: 2}
        done: {type: boolean}
        tags:
          type: array
          maxItems: 2
          items: {type: string, enum: [red, blue]}
`

func TestContractBodyFormAndText(t *testing.T) {
	c, err := compileContract([]byte(bodyFormSpec))
	if err != nil {
		t.Fatalf("합성 명세를 컴파일하지 못했다: %v", err)
	}
	const form, text = bodyFormMedia, bodyTextMedia
	cases := []struct {
		name, path, media, body string
		want                    contractIssue
	}{
		{"모든 타입", "/closed", form, "title=a&count=3&ratio=1.5&done=true&tags=red&tags=blue", contractOK},
		{"배열 값 하나", "/closed", form, "title=a&tags=red", contractOK},
		{"charset", "/closed", form + "; charset=UTF-8", "title=a", contractOK},
		{"인코딩한 한글과 공백", "/closed", form, "title=%EA%B0%80+%EB%82%98", contractOK},
		{"인코딩한 구분자", "/closed", form, "title=%26%3D%3B", contractOK},
		{"인코딩한 이름", "/closed", form, "%74itle=a", contractOK},

		{"필수 누락", "/closed", form, "count=3", contractBody},
		{"필수 본문 없음", "/closed", form, "", contractBody},
		{"빈 문자열 길이", "/closed", form, "title=", contractBody},
		{"긴 문자열", "/closed", form, "title=abcdef", contractBody},
		{"정수 형식", "/closed", form, "title=a&count=3.0", contractBody},
		{"빈 정수", "/closed", form, "title=a&count=", contractBody},
		{"정수 범위", "/closed", form, "title=a&count=10", contractBody},
		{"수 형식", "/closed", form, "title=a&ratio=NaN", contractBody},
		{"수 범위", "/closed", form, "title=a&ratio=2.1", contractBody},
		{"불리언 형식", "/closed", form, "title=a&done=1", contractBody},
		{"배열 원소", "/closed", form, "title=a&tags=red&tags=green", contractBody},
		{"배열 길이", "/closed", form, "title=a&tags=red&tags=red&tags=blue", contractBody},
		{"추가 이름 금지", "/closed", form, "title=a&other=1", contractBody},
		{"잘못된 퍼센트 표기", "/closed", form, "title=%zz", contractBody},
		{"잘못된 UTF-8", "/closed", form, "title=%FF", contractBody},
		{"이름의 잘못된 UTF-8", "/open", form, "%FF=a", contractBody},
		{"인코딩하지 않은 세미콜론", "/closed", form, "title=a;count=3", contractBody},

		{"반복", "/closed", form, "title=a&title=b", contractAmbiguous},
		{"인코딩한 이름과 반복", "/closed", form, "title=a&%74itle=b", contractAmbiguous},
		{"반복한 값의 위반", "/closed", form, "title=a&title=abcdef", contractBody},
		{"반복보다 다른 위반 우선", "/closed", form, "title=a&title=b&count=10", contractBody},
		{"큰 지수", "/closed", form, "title=a&ratio=1e1000", contractUnsupported},
		{"큰 지수보다 다른 위반 우선", "/closed", form, "title=a&ratio=1e1000&count=10", contractBody},

		{"추가 이름 허용", "/open", form, "title=a&other=1", contractOK},
		{"추가 이름 반복", "/open", form, "other=1&other=2", contractAmbiguous},
		{"선택 본문 없음", "/open", form, "", contractOK},
		{"추가 이름의 타입", "/typed", form, "other=1", contractOK},
		{"추가 이름의 타입 위반", "/typed", form, "other=a", contractBody},

		{"텍스트", "/text", text, "abcd", contractOK},
		{"글자 수로 세는 길이", "/text", text + "; charset=utf-8", "가나다라", contractOK},
		{"짧은 텍스트", "/text", text, "a", contractBody},
		{"긴 텍스트", "/text", text, "abcde", contractBody},
		{"텍스트 패턴", "/text", text, "ab1", contractBody},
		{"텍스트의 잘못된 UTF-8", "/text", text, "ab\xff", contractBody},
		{"텍스트의 다른 문자 집합", "/text", text + "; charset=euc-kr", "ab", contractMedia},

		{"양식 자리의 텍스트", "/closed", text, "title=a", contractMedia},
		{"텍스트 자리의 양식", "/text", form, "ab", contractMedia},
		{"함께 선언한 JSON", "/both", "application/json", `{"title":"a"}`, contractOK},
		{"함께 선언한 양식", "/both", form, "title=a", contractOK},
		{"JSON으로 보낸 양식", "/both", "application/json", "title=a", contractBody},
		{"양식으로 보낸 JSON", "/both", form, `{"title":"a"}`, contractBody},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := contractRequest("POST", tc.path, tc.body)
			http.Header(r.Header).Set("Content-Type", tc.media)
			if got := c.inspect(r, []byte(tc.body)); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	t.Run("압축된 양식", func(t *testing.T) {
		r := contractRequest("POST", "/closed", "title=a")
		http.Header(r.Header).Set("Content-Type", form)
		http.Header(r.Header).Set("Content-Encoding", "gzip")
		if got := c.inspect(r, []byte("title=a")); got != contractUnsupported {
			t.Fatalf("got %q, want %q", got, contractUnsupported)
		}
	})
}

func TestContractBodyFormAndTextRejects(t *testing.T) {
	const marker = "secretmarker"
	const base = `openapi: 3.1.0
paths:
  /synthetic:
    post:
      requestBody:
        content:
          %s: %s
`
	const form, text = bodyFormMedia, bodyTextMedia
	cases := []struct{ name, media, value string }{
		{"양식의 스키마 없음", form, `{}`},
		{"양식의 encoding", form, `{schema: {type: object}, encoding: {secretmarker: {style: form}}}`},
		{"객체가 아닌 양식", form, `{schema: {type: string}}`},
		{"타입 없는 양식", form, `{schema: {properties: {secretmarker: {type: string}}}}`},
		{"양식의 조합", form, `{schema: {type: object, allOf: [{required: [secretmarker]}]}}`},
		{"양식의 patternProperties", form, `{schema: {type: object, patternProperties: {secretmarker: {type: string}}}}`},
		{"중첩 객체", form, `{schema: {type: object, properties: {secretmarker: {type: object}}}}`},
		{"중첩 배열", form, `{schema: {type: object, properties: {secretmarker: {type: array, items: {type: array, items: {type: string}}}}}}`},
		{"원소 타입 없는 배열", form, `{schema: {type: object, properties: {secretmarker: {type: array}}}}`},
		{"여러 타입", form, `{schema: {type: object, properties: {secretmarker: {type: [string, integer]}}}}`},
		{"양식의 HTML 선언", form, `{schema: {type: object, properties: {secretmarker: {type: string, contentMediaType: text/html}}}}`},
		{"객체인 추가 이름", form, `{schema: {type: object, additionalProperties: {type: object}}}`},
		{"잘못된 required", form, `{schema: {type: object, required: secretmarker}}`},
		{"텍스트의 스키마 없음", text, `{}`},
		{"문자열이 아닌 텍스트", text, `{schema: {type: integer}}`},
		{"타입 없는 텍스트", text, `{schema: {minLength: 1}}`},
		{"텍스트의 잘못된 패턴", text, `{schema: {type: string, pattern: '(secretmarker'}}`},
		{"텍스트의 HTML 선언", text, `{schema: {type: string, contentMediaType: text/html}}`},
		{"다른 텍스트 형식", "text/csv", `{schema: {type: string}}`},
		{"여러 부분 양식", "multipart/form-data", `{schema: {type: object}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := compileContract(fmt.Appendf(nil, base, tc.media, tc.value))
			if c != nil || err != errBodyContract {
				t.Fatalf("지원하지 않는 명세를 받았거나 오류 범주가 다르다: %v", err)
			}
			if strings.Contains(fmt.Sprintf("%+v", err), marker) {
				t.Fatal("오류에 명세 내용이 남았다")
			}
		})
	}
}
