package gateman

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// errParameters는 명세의 이름이나 원래 오류를 담지 않는다.
var errParameters = errors.New("파라미터 명세 오류 또는 미지원")

var (
	headerToken = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	integerText = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
	numberText  = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)
	// 앞의 0을 뺀 지수가 네 자리 이상이면 검증 중 거대한 수가 만들어지므로 계산하지 않는다.
	hugeExponent = regexp.MustCompile(`[eE][+-]?0*[1-9][0-9]{3,}$`)
)

// parameterKey의 헤더 이름은 소문자다.
type parameterKey struct{ in, name string }

type parameter struct {
	parameterKey
	required bool
	array    bool
	kind     string // 원시값 또는 배열 원소의 타입
	schema   *jsonschema.Schema
}

type parameterSet struct {
	list  []parameter
	query map[string]bool
}

// compileParameters는 경로 공통 파라미터에 작업별 파라미터를 덮어쓴다.
func compileParameters(doc map[string]any, path string, common, own any) (*parameterSet, error) {
	variables, err := pathVariables(path)
	if err != nil {
		return nil, err
	}
	base, err := parameterList(doc, common)
	if err != nil {
		return nil, err
	}
	override, err := parameterList(doc, own)
	if err != nil {
		return nil, err
	}

	replaced := map[parameterKey]bool{}
	for _, p := range override {
		replaced[p.parameterKey] = true
	}
	set := &parameterSet{query: map[string]bool{}}
	for _, p := range base {
		if !replaced[p.parameterKey] {
			set.list = append(set.list, p)
		}
	}
	set.list = append(set.list, override...)

	matched := 0
	for _, p := range set.list {
		switch p.in {
		case "query":
			set.query[p.name] = true
		case "path":
			if !variables[p.name] {
				return nil, errParameters
			}
			matched++
		}
	}
	if matched != len(variables) {
		return nil, errParameters
	}
	return set, nil
}

// pathVariables는 경로 틀의 변수 이름을 모은다. 빈 이름, 중복, 짝이 맞지 않는 괄호는 오류다.
func pathVariables(path string) (map[string]bool, error) {
	names := map[string]bool{}
	for {
		start := strings.IndexAny(path, "{}")
		if start < 0 {
			return names, nil
		}
		if path[start] == '}' {
			return nil, errParameters
		}
		path = path[start+1:]
		end := strings.IndexAny(path, "{}/")
		if end <= 0 || path[end] != '}' || names[path[:end]] {
			return nil, errParameters
		}
		names[path[:end]] = true
		path = path[end+1:]
	}
}

func parameterList(doc map[string]any, raw any) ([]parameter, error) {
	if raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, errParameters
	}
	seen := map[parameterKey]bool{}
	var list []parameter
	for _, item := range items {
		object, err := localObject(doc, item, "parameters")
		if err != nil {
			return nil, errParameters
		}
		p, err := compileParameter(doc, object)
		if err != nil {
			return nil, err
		}
		if seen[p.parameterKey] {
			return nil, errParameters
		}
		seen[p.parameterKey] = true
		// OpenAPI는 이 세 헤더의 파라미터 정의를 무시하도록 정한다.
		if p.in == "header" && (p.name == "accept" || p.name == "content-type" || p.name == "authorization") {
			continue
		}
		list = append(list, p)
	}
	return list, nil
}

func compileParameter(doc, object map[string]any) (parameter, error) {
	for field := range object {
		switch field {
		case "name", "in", "required", "schema", "style", "explode", "allowReserved", "allowEmptyValue",
			"description", "deprecated", "example", "examples":
		default:
			if !strings.HasPrefix(field, "x-") {
				return parameter{}, errParameters
			}
		}
	}

	var p parameter
	p.name, _ = object["name"].(string)
	p.in, _ = object["in"].(string)
	style := "simple"
	switch p.in {
	case "path":
	case "query":
		style = "form"
	case "header":
		if !headerToken.MatchString(p.name) {
			return parameter{}, errParameters
		}
		p.name = strings.ToLower(p.name)
		// net/http가 Header에서 빼는 항목은 누락과 구분할 수 없다.
		if p.name == "host" || p.name == "transfer-encoding" || p.name == "trailer" {
			return parameter{}, errParameters
		}
	default:
		return parameter{}, errParameters
	}
	if given, found := object["style"]; p.name == "" || (found && given != style) {
		return parameter{}, errParameters
	}

	required, ok1 := boolField(object, "required", false)
	explode, ok2 := boolField(object, "explode", style == "form")
	reserved, ok3 := boolField(object, "allowReserved", false)
	empty, ok4 := boolField(object, "allowEmptyValue", false)
	if !ok1 || !ok2 || !ok3 || !ok4 || reserved || empty || (p.in == "path" && !required) {
		return parameter{}, errParameters
	}
	p.required = required

	raw, found := object["schema"]
	if !found {
		return parameter{}, errParameters
	}
	shape, err := localObject(doc, raw, "schemas")
	if err != nil {
		return parameter{}, errParameters
	}
	p.kind, _ = shape["type"].(string)
	if p.kind == "array" {
		_, tuple := shape["prefixItems"]
		if p.in != "query" || !explode || tuple {
			return parameter{}, errParameters
		}
		if shape, err = localObject(doc, shape["items"], "schemas"); err != nil {
			return parameter{}, errParameters
		}
		p.array = true
		p.kind, _ = shape["type"].(string)
	}
	switch p.kind {
	case "string", "integer", "number", "boolean":
	default:
		return parameter{}, errParameters
	}
	if p.schema, err = compileSchema(doc, raw); err != nil {
		return parameter{}, errParameters
	}
	return p, nil
}

// boolField는 필드가 없으면 기본값을, 불리언이 아니면 거짓을 함께 돌려준다.
func boolField(object map[string]any, name string, fallback bool) (value, ok bool) {
	raw, found := object[name]
	if !found {
		return fallback, true
	}
	value, ok = raw.(bool)
	return value, ok
}

// check는 명세 위반, 계산 범위 밖의 수, 모호성, 미정의 query 순으로 먼저 해당하는 관측을 돌려준다.
// captures의 값은 퍼센트 디코딩을 마친 것으로 본다.
func (p *parameterSet) check(r *http.Request, captures map[string]string) contractIssue {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return contractQuery
	}
	unsupported, ambiguous := false, false
	for _, item := range p.list {
		var values []string
		var issue contractIssue
		switch item.in {
		case "path":
			issue = contractPath
			if value, found := captures[item.name]; found {
				values = []string{value}
			}
		case "query":
			issue = contractQuery
			values = query[item.name]
		case "header":
			issue = contractHeader
			for name, found := range r.Header {
				if strings.EqualFold(name, item.name) {
					values = append(values, found...)
				}
			}
		}

		if len(values) == 0 {
			if item.required {
				return issue
			}
			continue
		}
		if !item.array && len(values) > 1 {
			ambiguous = true
			continue
		}
		valid, computable := item.accepts(values)
		if !valid {
			return issue
		}
		if !computable {
			unsupported = true
		}
	}
	if unsupported {
		return contractUnsupported
	}
	if ambiguous {
		return contractAmbiguous
	}
	for name := range query {
		if !p.query[name] {
			return contractExtra
		}
	}
	return contractOK
}

// accepts는 문자열을 선언한 타입으로 바꿔 스키마로 검증한다. 오류 내용은 값이 들어 있어 버린다.
// 형식은 모두 맞지만 계산 범위 밖의 수가 있으면 스키마로 검증하지 않고 computable을 거짓으로 돌려준다.
func (p parameter) accepts(values []string) (valid, computable bool) {
	computable = true
	converted := make([]any, 0, len(values))
	for _, text := range values {
		value, ok := primitive(p.kind, text)
		if !ok {
			return false, true
		}
		if p.kind == "number" && hugeExponent.MatchString(text) {
			computable = false
		}
		converted = append(converted, value)
	}
	if !computable {
		return true, false
	}
	if p.array {
		return p.schema.Validate(converted) == nil, true
	}
	return p.schema.Validate(converted[0]) == nil, true
}

func primitive(kind, text string) (any, bool) {
	switch kind {
	case "string":
		return text, true
	case "integer":
		return json.Number(text), integerText.MatchString(text)
	case "number":
		return json.Number(text), numberText.MatchString(text)
	case "boolean":
		return text == "true", text == "true" || text == "false"
	}
	return nil, false
}
