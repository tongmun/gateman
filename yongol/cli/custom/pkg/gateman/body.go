package gateman

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"mime"
	"strings"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// errBodyContract는 원인을 담지 않는다. 명세의 원문이나 이름이 새지 않게 한다.
var errBodyContract = errors.New("지원하지 않는 본문 명세")

// bodyContract는 요청 본문 명세다. 빈 값은 본문을 정의하지 않은 작업이다.
type bodyContract struct {
	required bool
	// media의 키는 소문자 매체 형식이다. 스키마가 없는 형식의 값은 nil이다.
	media map[string]*jsonschema.Schema
	// html은 HTML을 허용한 최상위 필드의 RFC 6901 포인터다. bodyHTMLMedia 본문에만 적용한다.
	html map[string]bool
}

// bodyHTMLMedia는 HTML 필드를 선언할 수 있는 유일한 매체 형식이다.
const bodyHTMLMedia = "application/json"

var bodyPointer = strings.NewReplacer("~", "~0", "/", "~1")

func compileBody(doc map[string]any, raw any) (*bodyContract, error) {
	b := &bodyContract{}
	if raw == nil {
		return b, nil
	}
	object, err := localObject(doc, raw, "requestBodies")
	if err != nil || !bodyFields(object, "description", "content", "required") {
		return nil, errBodyContract
	}
	if value, exists := object["required"]; exists {
		required, ok := value.(bool)
		if !ok {
			return nil, errBodyContract
		}
		b.required = required
	}
	content, ok := object["content"].(map[string]any)
	if !ok || len(content) == 0 {
		return nil, errBodyContract
	}
	b.media = make(map[string]*jsonschema.Schema, len(content))
	for name, value := range content {
		media, ok := bodyMedia(name)
		if _, exists := b.media[media]; !ok || exists {
			return nil, errBodyContract
		}
		if media == bodyHTMLMedia {
			value, b.html = bodyHTML(value)
		}
		schema, err := compileBodyMedia(doc, value)
		if err != nil {
			return nil, err
		}
		b.media[media] = schema
	}
	return b, nil
}

// bodyHTML은 스키마의 properties에 직접 선언한 HTML 필드를 모으고, 그 선언만 뺀 사본을 돌려준다.
// 참조나 조합 안, 중첩 속성 등 다른 자리의 contentMediaType은 남겨 두어 compileSchema가 거절하게 한다.
func bodyHTML(raw any) (any, map[string]bool) {
	object, _ := raw.(map[string]any)
	schema, _ := object["schema"].(map[string]any)
	properties, _ := schema["properties"].(map[string]any)
	pointers := map[string]bool{}
	fields := maps.Clone(properties)
	for name, value := range properties {
		property, _ := value.(map[string]any)
		if property["type"] != "string" || property["contentMediaType"] != "text/html" {
			continue
		}
		field := maps.Clone(property)
		delete(field, "contentMediaType")
		fields[name] = field
		pointers["/"+bodyPointer.Replace(name)] = true
	}
	if len(pointers) == 0 {
		return raw, nil
	}
	object, schema = maps.Clone(object), maps.Clone(schema)
	schema["properties"] = fields
	object["schema"] = schema
	return object, pointers
}

func compileBodyMedia(doc map[string]any, raw any) (*jsonschema.Schema, error) {
	object, ok := raw.(map[string]any)
	if !ok || !bodyFields(object, "schema", "example", "examples") {
		return nil, errBodyContract
	}
	value, exists := object["schema"]
	if !exists {
		return nil, nil
	}
	schema, err := compileSchema(doc, value)
	if err != nil || schema == nil {
		return nil, errBodyContract
	}
	return schema, nil
}

// bodyFields는 확장 필드(x-)와 names 외의 필드가 없는지 확인한다.
func bodyFields(object map[string]any, names ...string) bool {
	for field := range object {
		known := strings.HasPrefix(field, "x-")
		for _, name := range names {
			known = known || field == name
		}
		if !known {
			return false
		}
	}
	return true
}

// bodyMedia는 명세의 매체 형식을 정규화한다. JSON 계열만 받고,
// 파라미터는 JSON의 기본값과 같은 charset=utf-8만 받는다.
func bodyMedia(name string) (string, bool) {
	media, params, err := mime.ParseMediaType(name)
	if err != nil || strings.Contains(media, "*") || !bodyCharset(params) {
		return "", false
	}
	for param := range params {
		if param != "charset" {
			return "", false
		}
	}
	_, subtype, ok := strings.Cut(media, "/")
	return media, ok && (media == "application/json" || strings.HasSuffix(subtype, "+json"))
}

func bodyCharset(params map[string]string) bool {
	charset, exists := params["charset"]
	return !exists || strings.EqualFold(charset, "utf-8")
}

func (b *bodyContract) check(r *request, body []byte) contractIssue {
	if len(body) == 0 {
		if b.required {
			return contractBody
		}
		return contractOK
	}
	if b.media == nil {
		return contractExtra
	}
	schema, issue := b.match(r.headerValues("Content-Type"))
	if issue != contractOK {
		return issue
	}
	// 압축된 본문은 풀지 않으므로 JSON 위반으로 단정하지 않는다.
	for _, encoding := range r.headerValues("Content-Encoding") {
		if !strings.EqualFold(strings.TrimSpace(encoding), "identity") {
			return contractUnsupported
		}
	}
	value, issue := decodeBody(body)
	if issue != contractOK {
		return issue
	}
	if schema != nil && schema.Validate(value) != nil {
		return contractBody
	}
	return contractOK
}

// match는 Content-Type에 맞는 스키마를 고른다. charset 외의 파라미터는 판정에 쓰지 않는다.
func (b *bodyContract) match(types []string) (*jsonschema.Schema, contractIssue) {
	if len(types) > 1 {
		return nil, contractAmbiguous
	}
	if len(types) == 0 {
		return nil, contractMedia
	}
	media, params, err := mime.ParseMediaType(types[0])
	// mime은 값이 충돌하는 중복 파라미터를 문구로만 구분한다.
	if err != nil && strings.Contains(err.Error(), "duplicate parameter") {
		return nil, contractAmbiguous
	}
	schema, exists := b.media[media]
	if err != nil || !exists || !bodyCharset(params) {
		return nil, contractMedia
	}
	return schema, contractOK
}

// decodeBody는 UTF-8로 된 JSON 값 하나를 읽는다. 숫자는 json.Number로 보존한다.
func decodeBody(body []byte) (any, contractIssue) {
	// json.Valid가 문법과 꼬리값, 표준 라이브러리의 중첩 한도를 먼저 확인한다.
	if !utf8.Valid(body) || !json.Valid(body) {
		return nil, contractBody
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	return decodeBodyValue(dec)
}

func decodeBodyValue(dec *json.Decoder) (any, contractIssue) {
	token, err := dec.Token()
	if err != nil {
		return nil, contractBody
	}
	switch t := token.(type) {
	case json.Number:
		// 큰 지수는 big.Rat이 거대한 정수로 펼치므로 문자열만 보고 먼저 거른다.
		if !bodyExponent(t.String()) {
			return nil, contractUnsupported
		}
		// 소수 자릿수가 지나쳐 big.Rat이 거부하는 수는 스키마 검증기도 비교할 수 없다.
		if _, ok := new(big.Rat).SetString(t.String()); !ok {
			return nil, contractUnsupported
		}
	case json.Delim:
		if t == '{' {
			return decodeBodyObject(dec)
		}
		return decodeBodyArray(dec)
	}
	return token, contractOK
}

// bodyExponent는 JSON 숫자의 지수 절댓값이 앞의 0을 빼고 세 자리 이하인지 본다.
func bodyExponent(number string) bool {
	i := strings.IndexAny(number, "eE")
	if i < 0 {
		return true
	}
	return len(strings.TrimLeft(strings.TrimLeft(number[i+1:], "+-"), "0")) <= 3
}

func decodeBodyObject(dec *json.Decoder) (any, contractIssue) {
	object := map[string]any{}
	for dec.More() {
		token, err := dec.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, contractBody
		}
		if _, exists := object[key]; exists {
			return nil, contractAmbiguous
		}
		value, issue := decodeBodyValue(dec)
		if issue != contractOK {
			return nil, issue
		}
		object[key] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, contractBody
	}
	return object, contractOK
}

func decodeBodyArray(dec *json.Decoder) (any, contractIssue) {
	array := []any{}
	for dec.More() {
		value, issue := decodeBodyValue(dec)
		if issue != contractOK {
			return nil, issue
		}
		array = append(array, value)
	}
	if _, err := dec.Token(); err != nil {
		return nil, contractBody
	}
	return array, contractOK
}
