package gateman

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// observePath는 퍼센트 표기와 변수가 없는 정적 경로다. 빈 조각과 점 조각은 observeEntry가 따로 거절한다.
var observePath = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)

// observeUpgrade는 kind가 wss인 요청에 필요한 두 헤더다. Connection은 콤마로 나눈 항목 중 하나가 upgrade여야 한다.
// Sec-WebSocket-Key와 Authorization은 관측에서 빠지므로 요구하지 않는다.
var observeUpgrade = []any{
	map[string]any{
		"name": "Connection", "in": "header", "required": true,
		"schema": map[string]any{"type": "string", "pattern": `^(.*,)?[ \t]*[Uu][Pp][Gg][Rr][Aa][Dd][Ee][ \t]*(,.*)?$`},
	},
	map[string]any{
		"name": "Upgrade", "in": "header", "required": true,
		"schema": map[string]any{"type": "string", "pattern": "^[Ww][Ee][Bb][Ss][Oo][Cc][Kk][Ee][Tt]$"},
	},
}

// compileObserve는 루트의 x-yongol-observe를 정적 경로로 옮긴다. routes는 paths에서 컴파일한 경로다.
// 쿼리와 본문은 선언할 수 없으므로 들어오면 명세 외 입력으로 관찰한다.
// auth는 원본 서버가 맡은 인증 경계를 알리는 값이다. 형식만 확인하며 허용이나 거절의 근거로 쓰지 않는다.
func compileObserve(doc map[string]any, routes []contractPathItem) ([]contractPathItem, error) {
	raw, exists := doc["x-yongol-observe"]
	if !exists {
		return nil, nil
	}
	entries, ok := raw.([]any)
	if !ok || len(entries) == 0 {
		return nil, errContractPaths
	}
	var items []contractPathItem
	for _, entry := range entries {
		method, path, kind, ok := observeEntry(entry)
		if !ok {
			return nil, errContractPaths
		}
		parts := strings.Split(path[1:], "/")
		if slices.ContainsFunc(routes, func(p contractPathItem) bool {
			_, matched := p.capture(parts)
			return matched
		}) {
			return nil, errContractPaths
		}
		i := slices.IndexFunc(items, func(p contractPathItem) bool { return p.exact == path })
		if i < 0 {
			item := contractPathItem{static: true, exact: path, operations: map[string]contractOperation{}}
			for _, part := range parts {
				item.segments = append(item.segments, contractSegment{literal: part})
			}
			i, items = len(items), append(items, item)
		}
		if _, exists := items[i].operations[method]; exists {
			return nil, errContractPaths
		}
		var parameters any
		if kind == "wss" {
			parameters = observeUpgrade
		}
		set, err := compileParameters(doc, path, nil, parameters)
		if err != nil {
			return nil, err
		}
		items[i].operations[method] = contractOperation{parameters: set, body: &bodyContract{}}
	}
	return items, nil
}

// observeEntry는 네 필드가 모두 문자열이고 허용한 값인 항목만 받는다.
func observeEntry(raw any) (method, path, kind string, ok bool) {
	fields, _ := raw.(map[string]any)
	if len(fields) != 4 {
		return "", "", "", false
	}
	method, _ = fields["method"].(string)
	path, _ = fields["path"].(string)
	kind, _ = fields["kind"].(string)
	auth, _ := fields["auth"].(string)

	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodHead, http.MethodOptions:
	default:
		return "", "", "", false
	}
	if !observePath.MatchString(path) || strings.Contains(path, "//") {
		return "", "", "", false
	}
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return "", "", "", false
		}
	}
	if kind != "http" && (kind != "wss" || method != http.MethodGet) {
		return "", "", "", false
	}
	if auth != "public" && auth != "session" && auth != "bearer" {
		return "", "", "", false
	}
	return method, path, kind, true
}
