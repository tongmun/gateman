package gateman

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// contractIssue는 요청이 명세와 어긋난 종류다. 요청이나 명세의 내용은 담지 않는다.
type contractIssue string

const (
	contractOK          contractIssue = ""
	contractUnsupported contractIssue = "unsupported"
	contractRoute       contractIssue = "route"
	contractMethod      contractIssue = "method"
	contractPath        contractIssue = "path"
	contractQuery       contractIssue = "query"
	contractHeader      contractIssue = "header"
	contractBody        contractIssue = "body"
	contractMedia       contractIssue = "media"
	contractAmbiguous   contractIssue = "ambiguous"
	contractExtra       contractIssue = "extra"
)

// weight는 명확한 위반을 판단 불가와 관찰보다 앞세운다.
func (i contractIssue) weight() int {
	switch i {
	case contractOK:
		return 0
	case contractExtra:
		return 1
	case contractAmbiguous:
		return 2
	case contractUnsupported:
		return 3
	}
	return 4
}

// 명세를 쓸 수 없는 까닭의 범주다. 명세나 원래 오류의 내용은 담지 않는다.
// 파라미터와 본문은 errParameters와 errBodyContract로 알린다.
var (
	errContractDocument = errors.New("gateman: 명세 문서 형식 오류 또는 외부 참조")
	errContractVersion  = errors.New("gateman: 지원하지 않는 명세 판 또는 스키마 방언")
	errContractServers  = errors.New("gateman: 지원하지 않는 servers")
	errContractPaths    = errors.New("gateman: 경로·메서드가 없거나 겹치거나 지원하지 않음")
)

var openAPIVersion = regexp.MustCompile(`^3\.1\.[0-9]+$`)

// request는 명세와 대조할 요청이다. 본문은 따로 받는다.
type request struct {
	Method string
	URL    *url.URL
	Header map[string][]string
}

// headerValues는 이름의 대소문자를 가리지 않고 헤더 값을 모은다.
func (r *request) headerValues(name string) []string {
	var values []string
	for key, found := range r.Header {
		if strings.EqualFold(key, name) {
			values = append(values, found...)
		}
	}
	return values
}

// contract는 컴파일이 끝난 OpenAPI 3.1 명세다. 이후 바뀌지 않는다.
type contract struct {
	routes []contractPathItem
}

type contractPathItem struct {
	segments   []contractSegment
	static     bool
	exact      string                       // 관측 확장으로 선언한 경로. 비어 있지 않으면 요청 경로의 원문과 같아야 한다.
	operations map[string]contractOperation // 키는 대문자 메서드
}

// contractSegment는 경로 조각 하나다. name이 있으면 비어 있지 않은 조각을 받는 변수다.
type contractSegment struct {
	name, literal string
}

type contractOperation struct {
	parameters *parameterSet
	body       *bodyContract
}

// compileContract는 이름순으로 훑어 같은 명세에 늘 같은 오류를 돌려준다.
func compileContract(spec []byte) (*contract, error) {
	doc, ok := parseOpenAPI(spec)
	if !ok {
		return nil, errContractDocument
	}
	version, _ := doc["openapi"].(string)
	if !openAPIVersion.MatchString(version) || !supportedDialect(doc) {
		return nil, errContractVersion
	}
	if !supportedServers(doc) {
		return nil, errContractServers
	}
	paths, _ := doc["paths"].(map[string]any)
	c := &contract{}
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		if strings.HasPrefix(path, "x-") {
			continue
		}
		item, err := compilePathItem(doc, path, paths[path])
		if err != nil {
			return nil, err
		}
		for _, other := range c.routes {
			if item.conflicts(other) {
				return nil, errContractPaths
			}
		}
		c.routes = append(c.routes, item)
	}
	if len(c.routes) == 0 { // 그대로 쓰면 모든 요청이 없는 경로가 된다.
		return nil, errContractPaths
	}
	observed, err := compileObserve(doc, c.routes)
	if err != nil {
		return nil, err
	}
	c.routes = append(c.routes, observed...)
	return c, nil
}

// inspect는 요청을 명세와 대조한다. 본문은 body로만 받는다.
func (c *contract) inspect(r *request, body []byte) contractIssue {
	if c == nil || r == nil || r.URL == nil {
		return contractUnsupported
	}
	item, captures := c.match(r.URL.EscapedPath())
	if item == nil {
		return contractRoute
	}
	op, ok := item.operations[r.Method]
	if !ok {
		return contractMethod
	}
	issue := op.parameters.check(r, captures)
	if other := op.body.check(r, body); other.weight() > issue.weight() {
		issue = other
	}
	return issue
}

// match는 정적 경로를 먼저 고른다. 변수 경로끼리는 컴파일 때 겹침을 거절했으므로 하나만 맞는다.
func (c *contract) match(escaped string) (*contractPathItem, map[string]string) {
	rest, ok := strings.CutPrefix(escaped, "/")
	if !ok {
		return nil, nil
	}
	parts := strings.Split(rest, "/")
	for i, part := range parts {
		decoded, err := url.PathUnescape(part)
		if err != nil {
			return nil, nil
		}
		parts[i] = decoded
	}
	var found *contractPathItem
	var captures map[string]string
	for i := range c.routes {
		item := &c.routes[i]
		if item.exact != "" && item.exact != escaped {
			continue
		}
		values, ok := item.capture(parts)
		if !ok {
			continue
		}
		if item.static {
			return item, values
		}
		found, captures = item, values
	}
	return found, captures
}

func (p *contractPathItem) capture(parts []string) (map[string]string, bool) {
	if len(parts) != len(p.segments) {
		return nil, false
	}
	values := map[string]string{}
	for i, s := range p.segments {
		if s.name == "" {
			if parts[i] != s.literal {
				return nil, false
			}
			continue
		}
		if parts[i] == "" {
			return nil, false
		}
		values[s.name] = parts[i]
	}
	return values, true
}

// conflicts는 우선순위를 정할 수 없는 두 경로가 같은 요청에 맞을 수 있는지 본다.
func (p contractPathItem) conflicts(other contractPathItem) bool {
	if p.static != other.static || len(p.segments) != len(other.segments) {
		return false
	}
	for i, a := range p.segments {
		b := other.segments[i]
		switch {
		case a.name == "" && b.name == "":
			if a.literal != b.literal {
				return false
			}
		case a.name == "" && a.literal == "", b.name == "" && b.literal == "":
			return false // 변수는 빈 조각을 받지 않는다.
		}
	}
	return true
}

func compilePathItem(doc map[string]any, path string, raw any) (contractPathItem, error) {
	item := contractPathItem{operations: map[string]contractOperation{}}
	fields, ok := raw.(map[string]any)
	if !ok {
		return item, errContractPaths
	}
	if item.segments, item.static, ok = compileTemplate(path); !ok {
		return item, errContractPaths
	}
	if !supportedServers(fields) {
		return item, errContractServers
	}
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		if strings.HasPrefix(key, "x-") {
			continue
		}
		value := fields[key]
		if value == nil {
			return item, errContractPaths
		}
		switch key {
		case "summary", "description", "servers", "parameters":
		case "get", "put", "post", "delete", "options", "head", "patch", "trace":
			op, err := compileOperation(doc, path, fields["parameters"], value)
			if err != nil {
				return item, err
			}
			item.operations[strings.ToUpper(key)] = op
		default: // $ref 포함
			return item, errContractPaths
		}
	}
	if len(item.operations) == 0 { // 그대로 쓰면 이 경로의 모든 요청이 없는 메서드가 된다.
		return item, errContractPaths
	}
	return item, nil
}

func compileOperation(doc map[string]any, path string, common, raw any) (contractOperation, error) {
	var op contractOperation
	fields, ok := raw.(map[string]any)
	if !ok {
		return op, errContractPaths
	}
	if !supportedServers(fields) {
		return op, errContractServers
	}
	for key, value := range fields {
		if strings.HasPrefix(key, "x-") {
			continue
		}
		if value == nil {
			return op, errContractPaths
		}
		switch key {
		case "tags", "summary", "description", "externalDocs", "operationId", "parameters",
			"requestBody", "responses", "callbacks", "deprecated", "security", "servers":
		default:
			return op, errContractPaths
		}
	}
	var err error
	if op.parameters, err = compileParameters(doc, path, common, fields["parameters"]); err != nil {
		return op, err
	}
	op.body, err = compileBody(doc, fields["requestBody"])
	return op, err
}

// compileTemplate은 조각 전체가 {name}인 변수만 지원한다.
func compileTemplate(path string) (segments []contractSegment, static, ok bool) {
	rest, ok := strings.CutPrefix(path, "/")
	if !ok || strings.ContainsAny(path, "?#") {
		return nil, false, false
	}
	static = true
	seen := map[string]bool{}
	for _, part := range strings.Split(rest, "/") {
		if !strings.ContainsAny(part, "{}") {
			literal, err := url.PathUnescape(part)
			if err != nil {
				return nil, false, false
			}
			segments = append(segments, contractSegment{literal: literal})
			continue
		}
		name := strings.TrimSuffix(strings.TrimPrefix(part, "{"), "}")
		if part != "{"+name+"}" || name == "" || strings.ContainsAny(name, "{}") || seen[name] {
			return nil, false, false
		}
		seen[name], static = true, false
		segments = append(segments, contractSegment{name: name})
	}
	return segments, static, true
}

func supportedDialect(doc map[string]any) bool {
	raw, ok := doc["jsonSchemaDialect"]
	return !ok || raw == "https://spec.openapis.org/oas/3.1/dialect/base" ||
		raw == "https://json-schema.org/draft/2020-12/schema"
}

// supportedServers는 경로 접두사나 변수가 있는 servers를 거절한다.
func supportedServers(fields map[string]any) bool {
	raw, ok := fields["servers"]
	if !ok {
		return true
	}
	servers, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, s := range servers {
		server, _ := s.(map[string]any)
		address, ok := server["url"].(string)
		if !ok || strings.ContainsAny(address, "{}?#") {
			return false
		}
		u, err := url.Parse(address)
		if err != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") {
			return false
		}
	}
	return true
}

// parseOpenAPI는 YAML 또는 JSON 문서 하나를 읽는다.
func parseOpenAPI(spec []byte) (map[string]any, bool) {
	decoder := yaml.NewDecoder(bytes.NewReader(spec))
	var root, extra yaml.Node
	if decoder.Decode(&root) != nil || !errors.Is(decoder.Decode(&extra), io.EOF) || !prepareYAML(&root) {
		return nil, false
	}
	var doc map[string]any
	if root.Decode(&doc) != nil {
		return nil, false
	}
	return doc, true
}

// prepareYAML은 JSON으로 옮길 수 없는 값과 외부 참조를 거절한다.
// 따옴표 없는 응답 코드 같은 키와 날짜 값은 JSON처럼 문자열로 읽게 한다.
func prepareYAML(n *yaml.Node) bool {
	switch n.Kind {
	case yaml.AliasNode:
		return true // 대상은 정의된 자리에서 검사한다.
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!str", "!!int", "!!bool", "!!null":
			return true
		case "!!float":
			value := strings.ToLower(n.Value)
			return !strings.Contains(value, "inf") && !strings.Contains(value, "nan")
		case "!!timestamp":
			n.Tag = "!!str"
			return true
		}
		return false
	case yaml.MappingNode:
		if n.ShortTag() != "!!map" {
			return false
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			if key.Kind != yaml.ScalarNode || key.Anchor != "" || key.ShortTag() == "!!merge" {
				return false
			}
			key.Tag = "!!str"
			if (key.Value == "$ref" || key.Value == "$dynamicRef") && externalRef(value) || !prepareYAML(value) {
				return false
			}
		}
		return true
	case yaml.SequenceNode:
		if n.ShortTag() != "!!seq" {
			return false
		}
	}
	for _, child := range n.Content {
		if !prepareYAML(child) {
			return false
		}
	}
	return true
}

// externalRef는 문서 밖을 가리키는 참조인지 본다. 이름이 $ref인 속성의 스키마는 문자열이 아니다.
func externalRef(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n.Kind == yaml.ScalarNode && !strings.HasPrefix(n.Value, "#")
}
