package gateman

import (
	"encoding/json"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// bodyForm은 application/x-www-form-urlencoded 본문의 명세다.
type bodyForm struct {
	required []string
	fields   map[string]*bodyFormField
	extra    *bodyFormField // properties에 없는 이름의 명세. nil이면 closed를 따른다.
	closed   bool           // properties에 없는 이름을 금지한다.
}

// bodyFormField는 원시값 하나 또는 같은 이름을 반복해 보내는 원시값 배열이다.
type bodyFormField struct {
	array  bool
	kind   string // 원시값 또는 배열 원소의 타입
	schema *jsonschema.Schema
}

// compileBodyForm은 type, properties, required, additionalProperties로 된 객체만 받는다.
// 조합이나 속성 수 제한처럼 검사하지 않는 키워드는 무시하지 않고 거절한다.
func compileBodyForm(doc map[string]any, raw any) (*bodyForm, error) {
	object, err := localObject(doc, raw, "schemas")
	if err != nil || object["type"] != "object" {
		return nil, errBodyContract
	}
	f := &bodyForm{fields: map[string]*bodyFormField{}}
	for key, value := range object {
		switch key {
		case "type":
		case "properties":
			properties, ok := value.(map[string]any)
			if !ok {
				return nil, errBodyContract
			}
			for name, property := range properties {
				if f.fields[name], err = compileBodyFormField(doc, property); err != nil {
					return nil, err
				}
			}
		case "required":
			names, ok := value.([]any)
			if !ok {
				return nil, errBodyContract
			}
			for _, item := range names {
				name, ok := item.(string)
				if !ok {
					return nil, errBodyContract
				}
				f.required = append(f.required, name)
			}
		case "additionalProperties":
			if allowed, ok := value.(bool); ok {
				f.closed = !allowed
			} else if f.extra, err = compileBodyFormField(doc, value); err != nil {
				return nil, err
			}
		default:
			if schemaKeywords[key] != schemaAnnotation && !strings.HasPrefix(key, "x-") {
				return nil, errBodyContract
			}
		}
	}
	return f, nil
}

func compileBodyFormField(doc map[string]any, raw any) (*bodyFormField, error) {
	shape, err := localObject(doc, raw, "schemas")
	if err != nil {
		return nil, errBodyContract
	}
	f := &bodyFormField{}
	f.kind, _ = shape["type"].(string)
	if f.kind == "array" {
		if _, tuple := shape["prefixItems"]; tuple {
			return nil, errBodyContract
		}
		if shape, err = localObject(doc, shape["items"], "schemas"); err != nil {
			return nil, errBodyContract
		}
		f.array = true
		f.kind, _ = shape["type"].(string)
	}
	switch f.kind {
	case "string", "integer", "number", "boolean":
	default:
		return nil, errBodyContract
	}
	if f.schema, err = compileSchema(doc, raw); err != nil {
		return nil, errBodyContract
	}
	return f, nil
}

// check는 모든 이름을 대조해 가장 무거운 진단을 돌려준다.
// 반복된 이름 하나가 다른 이름의 명확한 위반을 가리지 못하게 한다.
func (f *bodyForm) check(body []byte) contractIssue {
	// 잘못된 퍼센트 표기와 인코딩하지 않은 세미콜론은 ParseQuery가 거절한다.
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return contractBody
	}
	for _, name := range f.required {
		if len(values[name]) == 0 {
			return contractBody
		}
	}
	found := contractOK
	for name, texts := range values {
		if issue := f.checkField(name, texts); issue.weight() > found.weight() {
			found = issue
		}
	}
	return found
}

func (f *bodyForm) checkField(name string, texts []string) contractIssue {
	if !utf8.ValidString(name) {
		return contractBody
	}
	for _, text := range texts {
		if !utf8.ValidString(text) {
			return contractBody
		}
	}
	field := f.fields[name]
	if field == nil {
		if f.closed {
			return contractBody
		}
		field = f.extra
	}
	if field != nil {
		return field.check(texts)
	}
	if len(texts) > 1 {
		return contractAmbiguous
	}
	return contractOK
}

// check는 문자열을 선언한 타입으로 바꿔 검증한다. 배열이 아닌 이름의 반복은 어느 값을 쓸지 정할 수 없다.
func (f *bodyFormField) check(texts []string) contractIssue {
	computable := true
	converted := make([]any, 0, len(texts))
	for _, text := range texts {
		value, ok := primitive(f.kind, text)
		if !ok {
			return contractBody
		}
		if number, ok := value.(json.Number); ok && !bodyNumber(number.String()) {
			computable = false
		}
		converted = append(converted, value)
	}
	if !computable {
		return contractUnsupported
	}
	if f.array {
		if f.schema.Validate(converted) != nil {
			return contractBody
		}
		return contractOK
	}
	for _, value := range converted {
		if f.schema.Validate(value) != nil {
			return contractBody
		}
	}
	if len(converted) > 1 {
		return contractAmbiguous
	}
	return contractOK
}
