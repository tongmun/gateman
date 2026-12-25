package gateman

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	schemaURL     = "https://gateman.invalid/schema"
	schemaDialect = "https://json-schema.org/draft/2020-12/schema"
	schemaOASBase = "https://spec.openapis.org/oas/3.1/dialect/base"
)

// 원문, 경로, 필드명이 새지 않도록 명세 오류는 이 하나로만 알린다.
var errSchemaUnsupported = errors.New(string(contractUnsupported))

type schemaKeyword int

const (
	schemaValue      schemaKeyword = iota + 1 // 값을 그대로 옮긴다
	schemaAnnotation                          // 검증에 쓰지 않으므로 버린다
	schemaChild                               // 하위 값에 적용하는 스키마
	schemaChildList
	schemaChildMap
	schemaSame // 같은 값에 적용하는 스키마
	schemaSameList
	schemaSameMap
)

// 여기에 없는 키워드는 조용히 무시하지 않고 미지원으로 진단한다.
var schemaKeywords = map[string]schemaKeyword{
	"type": schemaValue, "enum": schemaValue, "const": schemaValue,
	"multipleOf": schemaValue, "maximum": schemaValue, "exclusiveMaximum": schemaValue,
	"minimum": schemaValue, "exclusiveMinimum": schemaValue,
	"maxLength": schemaValue, "minLength": schemaValue, "pattern": schemaValue,
	"maxItems": schemaValue, "minItems": schemaValue, "uniqueItems": schemaValue,
	"maxContains": schemaValue, "minContains": schemaValue,
	"maxProperties": schemaValue, "minProperties": schemaValue,
	"required": schemaValue, "dependentRequired": schemaValue,

	"title": schemaAnnotation, "description": schemaAnnotation, "default": schemaAnnotation,
	"example": schemaAnnotation, "examples": schemaAnnotation, "deprecated": schemaAnnotation,
	"readOnly": schemaAnnotation, "writeOnly": schemaAnnotation, "$comment": schemaAnnotation,
	"externalDocs": schemaAnnotation, "discriminator": schemaAnnotation,

	"items": schemaChild, "contains": schemaChild, "additionalProperties": schemaChild,
	"propertyNames": schemaChild, "unevaluatedItems": schemaChild, "unevaluatedProperties": schemaChild,
	"prefixItems": schemaChildList,
	"properties":  schemaChildMap, "patternProperties": schemaChildMap,

	"not": schemaSame, "if": schemaSame, "then": schemaSame, "else": schemaSame,
	"allOf": schemaSameList, "anyOf": schemaSameList, "oneOf": schemaSameList,
	"dependentSchemas": schemaSameMap,
}

// 라이브러리는 모르는 format을 통과시키므로 실제로 검사하는 것만 허용한다.
var schemaFormats = map[string]bool{
	"date-time": true, "date": true, "time": true, "duration": true,
	"email": true, "hostname": true, "ipv4": true, "ipv6": true,
	"uri": true, "uri-reference": true, "uri-template": true, "uuid": true,
	"json-pointer": true, "relative-json-pointer": true, "regex": true,
	"int32": true, "int64": true,
}

type schemaLoader struct{}

func (schemaLoader) Load(string) (any, error) { return nil, errSchemaUnsupported }

// compileSchema는 raw와 그것이 참조하는 components/schemas만 복사해 컴파일한다.
func compileSchema(doc map[string]any, raw any) (*jsonschema.Schema, error) {
	if dialect, ok := doc["jsonSchemaDialect"]; ok && dialect != schemaDialect && dialect != schemaOASBase {
		return nil, errSchemaUnsupported
	}
	b := schemaBuilder{doc: doc, defs: map[string]any{}, edges: map[string][]string{}}
	root, err := b.convert(raw, "")
	if err != nil || b.cyclic() {
		return nil, errSchemaUnsupported
	}

	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	c.UseLoader(schemaLoader{})
	c.RegisterFormat(&jsonschema.Format{Name: "int32", Validate: schemaInteger(32)})
	c.RegisterFormat(&jsonschema.Format{Name: "int64", Validate: schemaInteger(64)})
	resource := map[string]any{"$defs": b.defs, "allOf": []any{root}}
	if err := c.AddResource(schemaURL, resource); err != nil {
		return nil, errSchemaUnsupported
	}
	compiled, err := c.Compile(schemaURL)
	if err != nil {
		return nil, errSchemaUnsupported
	}
	return compiled, nil
}

// localObject는 section 안의 단순 로컬 참조만 따라간다. 반환값은 원본이므로 읽기만 한다.
func localObject(doc map[string]any, raw any, section string) (map[string]any, error) {
	seen := map[string]bool{}
	for {
		object, ok := raw.(map[string]any)
		if !ok || object == nil {
			return nil, errSchemaUnsupported
		}
		ref, ok := object["$ref"]
		if !ok {
			return object, nil
		}
		for key := range object {
			if key != "$ref" && key != "summary" && key != "description" {
				return nil, errSchemaUnsupported
			}
		}
		name, target, err := localTarget(doc, ref, section)
		if err != nil || seen[name] {
			return nil, errSchemaUnsupported
		}
		seen[name] = true
		raw = target
	}
}

func localTarget(doc map[string]any, ref any, section string) (string, any, error) {
	text, _ := ref.(string)
	name, ok := strings.CutPrefix(text, "#/components/"+section+"/")
	if !ok || !componentName(name) {
		return "", nil, errSchemaUnsupported
	}
	components, _ := doc["components"].(map[string]any)
	entries, _ := components[section].(map[string]any)
	target, ok := entries[name]
	if !ok {
		return "", nil, errSchemaUnsupported
	}
	return name, target, nil
}

// componentName은 OpenAPI의 구성요소 이름 규칙이다. 이스케이프가 필요한 이름은 없다.
func componentName(name string) bool {
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return name != ""
}

type schemaBuilder struct {
	doc   map[string]any
	defs  map[string]any
	edges map[string][]string // 같은 값에 다시 적용되는 참조
}

// convert의 owner는 같은 값을 검사 중인 구성요소 이름이고, 없으면 빈 문자열이다.
func (b *schemaBuilder) convert(raw any, owner string) (any, error) {
	if value, ok := raw.(bool); ok {
		return value, nil
	}
	object, ok := raw.(map[string]any)
	if !ok || object == nil {
		return nil, errSchemaUnsupported
	}
	out := make(map[string]any, len(object))
	for key, value := range object {
		var converted any
		var err error
		switch key {
		case "$ref":
			converted, err = b.reference(value, owner)
		case "$schema":
			if value != schemaDialect {
				return nil, errSchemaUnsupported
			}
			continue
		case "format":
			name, _ := value.(string)
			if !schemaFormats[name] {
				return nil, errSchemaUnsupported
			}
			converted = name
		default:
			kind := schemaKeywords[key]
			if kind == schemaAnnotation || strings.HasPrefix(key, "x-") {
				continue
			}
			converted, err = b.keyword(kind, value, owner)
		}
		if err != nil {
			return nil, err
		}
		out[key] = converted
	}
	return out, nil
}

func (b *schemaBuilder) keyword(kind schemaKeyword, value any, owner string) (any, error) {
	switch kind {
	case schemaValue:
		return copySchemaValue(value)
	case schemaChild:
		return b.convert(value, "")
	case schemaChildList:
		return b.list(value, "")
	case schemaChildMap:
		return b.object(value, "")
	case schemaSame:
		return b.convert(value, owner)
	case schemaSameList:
		return b.list(value, owner)
	case schemaSameMap:
		return b.object(value, owner)
	}
	return nil, errSchemaUnsupported
}

func (b *schemaBuilder) list(raw any, owner string) (any, error) {
	items, ok := raw.([]any)
	if !ok {
		return nil, errSchemaUnsupported
	}
	out := make([]any, len(items))
	for i, item := range items {
		converted, err := b.convert(item, owner)
		if err != nil {
			return nil, err
		}
		out[i] = converted
	}
	return out, nil
}

func (b *schemaBuilder) object(raw any, owner string) (any, error) {
	object, ok := raw.(map[string]any)
	if !ok {
		return nil, errSchemaUnsupported
	}
	out := make(map[string]any, len(object))
	for name, item := range object {
		converted, err := b.convert(item, owner)
		if err != nil {
			return nil, err
		}
		out[name] = converted
	}
	return out, nil
}

func (b *schemaBuilder) reference(raw any, owner string) (any, error) {
	name, target, err := localTarget(b.doc, raw, "schemas")
	if err != nil {
		return nil, err
	}
	if owner != "" {
		b.edges[owner] = append(b.edges[owner], name)
	}
	if _, ok := b.defs[name]; !ok {
		b.defs[name] = true // 재귀 스키마가 다시 들어오지 않게 자리를 잡는다
		converted, err := b.convert(target, name)
		if err != nil {
			return nil, err
		}
		b.defs[name] = converted
	}
	return "#/$defs/" + name, nil
}

// cyclic은 하위 값으로 내려가지 않고 되돌아오는, 끝나지 않는 참조를 찾는다.
func (b *schemaBuilder) cyclic() bool {
	state := map[string]int{}
	var visit func(string) bool
	visit = func(name string) bool {
		if state[name] != 0 {
			return state[name] == 1
		}
		state[name] = 1
		for _, next := range b.edges[name] {
			if visit(next) {
				return true
			}
		}
		state[name] = 2
		return false
	}
	for name := range b.edges {
		if visit(name) {
			return true
		}
	}
	return false
}

func copySchemaValue(raw any) (any, error) {
	switch value := raw.(type) {
	case nil, bool, string, json.Number, int, int64, uint64:
		return value, nil
	case float64:
		// 2^53 이상은 해석할 때 이미 반올림됐을 수 있다.
		if math.IsNaN(value) || math.Abs(value) >= 1<<53 {
			return nil, errSchemaUnsupported
		}
		return value, nil
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			copied, err := copySchemaValue(item)
			if err != nil {
				return nil, err
			}
			out[i] = copied
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(value))
		for name, item := range value {
			copied, err := copySchemaValue(item)
			if err != nil {
				return nil, err
			}
			out[name] = copied
		}
		return out, nil
	}
	return nil, errSchemaUnsupported
}

func schemaInteger(bits uint) func(any) error {
	limit := new(big.Int).Lsh(big.NewInt(1), bits-1)
	lowest := new(big.Int).Neg(limit)
	return func(raw any) error {
		switch raw.(type) {
		case json.Number, float32, float64, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		default:
			return nil // format은 숫자가 아닌 값에 적용하지 않는다
		}
		number, ok := new(big.Rat).SetString(fmt.Sprint(raw))
		if !ok || !number.IsInt() || number.Num().Cmp(lowest) < 0 || number.Num().Cmp(limit) >= 0 {
			return errSchemaUnsupported
		}
		return nil
	}
}
