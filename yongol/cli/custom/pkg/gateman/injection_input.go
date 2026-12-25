package gateman

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strings"
	"unicode/utf8"
)

const (
	inspectBodyLimit    = 64 << 10 // 넘기기 전에 메모리에 올려 검사할 본문의 최대 바이트 수.
	inspectTongmunLimit = 1 << 20  // 통문 /v1/ 경로의 application/json 본문과 파일 예외의 최대 바이트 수.
	inspectDepthLimit   = 64       // JSON 객체와 배열의 최대 중첩.
	inspectKeyLimit     = 10000    // JSON 문서 하나의 최대 이름 수. 중복 검사에 쓰는 메모리를 묶는다.
)

// inspectPointer는 이름을 RFC 6901의 참조 토큰으로 바꾼다.
var inspectPointer = strings.NewReplacer("~", "~0", "/", "~1")

// inspectFields는 쿼리와 본문의 이름과 문자열 값을 한 번 디코딩해 차례로 scan에 넘긴다. 헤더의 값은 넘기지 않는다.
// 서버가 받은 요청을 전제로 하므로 ContentLength가 0이면 본문이 없다고 본다.
//
// pointer는 application/json 최상위 객체의 직접 문자열 속성값에만 있고 나머지는 빈 문자열이다.
// 뒤에서 중복 이름이 나올 수 있으므로 status가 0일 때만 예외의 근거로 쓸 수 있다.
//
// checked는 본문을 오류 없이 끝까지 검사했다는 뜻이고, skipped는 통문 파일 예외라서 본문을 읽지 않았다는 뜻이다.
// status는 거절할 HTTP 상태이고 없으면 0이다. 쿼리가 잘못돼도 본문을 검사하며, 둘 다 잘못이면 쿼리의 상태를 남긴다.
func inspectFields(r *http.Request, tongmun bool, scan func(value, pointer string)) (checked, skipped bool, status int) {
	if !inspectPairs(r.URL.RawQuery, scan) {
		status = http.StatusBadRequest
	}
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return false, false, status
	}
	media, params := inspectMedia(r)
	if tongmun && media == "application/octet-stream" && len(params) == 0 && inspectFile(r) {
		return false, true, status
	}
	limit := int64(inspectBodyLimit)
	if tongmun && media == "application/json" && inspectTongmunPath(r.URL) {
		limit = inspectTongmunLimit
	}
	checked, bodyStatus := inspectBody(r, limit, inspectMethod(media, params), scan)
	if status == 0 {
		status = bodyStatus
	}
	return checked, false, status
}

// inspectFile은 매체 형식을 뺀 통문 파일 예외의 조건을 본다. 본문은 읽지 않는다.
func inspectFile(r *http.Request) bool {
	return inspectFilePut(r) && r.ContentLength >= 1 && r.ContentLength <= inspectTongmunLimit
}

// inspectFilePut은 통문 파일 예외의 메서드와 경로인지만 본다.
func inspectFilePut(r *http.Request) bool {
	return r.Method == http.MethodPut && r.URL.RawPath == "" && r.URL.Path == "/v1/files/content"
}

// inspectTongmunPath는 /v1/ 아래의 정규 경로인지 본다. 점 구간, 빈 구간, 표준과 다른 퍼센트 표기는 받지 않는다.
func inspectTongmunPath(u *url.URL) bool {
	return u.RawPath == "" && strings.HasPrefix(u.Path, "/v1/") && path.Clean(u.Path) == strings.TrimSuffix(u.Path, "/")
}

// inspectMedia는 본문의 매체 형식을 돌려준다. 하나로 정할 수 없거나 압축된 본문이면 빈 문자열이다.
func inspectMedia(r *http.Request) (string, map[string]string) {
	types := r.Header.Values("Content-Type")
	if len(types) != 1 {
		return "", nil
	}
	for _, encoding := range r.Header.Values("Content-Encoding") {
		if !strings.EqualFold(strings.TrimSpace(encoding), "identity") {
			return "", nil
		}
	}
	media, params, err := mime.ParseMediaType(types[0])
	if err != nil {
		return "", nil
	}
	return media, params
}

// inspectMethod는 매체 형식에 맞는 검사 방법을 고른다. 지원하지 않으면 nil이다.
func inspectMethod(media string, params map[string]string) func([]byte, func(string, string)) bool {
	if !bodyCharset(params) {
		return nil
	}
	switch {
	case media == "application/x-www-form-urlencoded":
		return inspectForm
	case media == "application/json":
		return inspectJSON
	case strings.HasSuffix(media, "+json"):
		return inspectJSONSuffix
	case media == "text/plain":
		return inspectText
	}
	return nil
}

// inspectBody는 본문을 한도까지만 읽어 검사한다. inspect가 nil이면 지원하지 않는 본문이다.
func inspectBody(r *http.Request, limit int64, inspect func([]byte, func(string, string)) bool, scan func(string, string)) (bool, int) {
	if r.ContentLength > limit {
		return false, http.StatusRequestEntityTooLarge
	}
	if inspect == nil {
		if r.ContentLength > 0 {
			return false, http.StatusUnsupportedMediaType
		}
		limit = 0 // 길이를 모르므로 비었는지만 확인한다.
	}
	body, ok := inspectRead(r, limit)
	switch {
	case !ok:
		return false, http.StatusBadRequest
	case len(body) == 0:
		return false, 0
	case inspect == nil:
		return false, http.StatusUnsupportedMediaType
	case int64(len(body)) > limit:
		return false, http.StatusRequestEntityTooLarge
	case !inspect(body, scan):
		return false, http.StatusBadRequest
	}
	return true, 0
}

// inspectRead는 ContentLength만큼, 길이를 모르면 limit보다 한 바이트 더까지 읽고 읽은 바이트를 본문 앞에 되돌려 놓는다.
// 원래 본문은 닫지 않는다. 되돌린 본문을 닫으면 원래 본문이 닫힌다.
func inspectRead(r *http.Request, limit int64) ([]byte, bool) {
	original := r.Body
	var body []byte
	var err error
	if r.ContentLength < 0 {
		body, err = io.ReadAll(io.LimitReader(original, limit+1))
	} else {
		body = make([]byte, r.ContentLength)
		var n int
		n, err = io.ReadFull(original, body)
		body = body[:n]
	}
	r.Body = &inspectedBody{io.MultiReader(bytes.NewReader(body), original), original, body}
	return body, err == nil
}

// inspectedBody는 inspectRead가 되돌려 놓은 본문이다. data는 검사한 바이트이며 고치지 않는다.
type inspectedBody struct {
	io.Reader
	io.Closer
	data []byte
}

// inspectPairs는 &로 나눈 이름과 값을 중복까지 모두 넘긴다. 세미콜론은 구분자가 아니라 값의 일부로 본다.
// 잘못된 항목이 있어도 나머지를 계속 넘기고 false를 돌려준다.
func inspectPairs(raw string, scan func(string, string)) bool {
	ok := true
	for pair := range strings.SplitSeq(raw, "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		for _, part := range [...]string{name, value} {
			text, err := url.QueryUnescape(part)
			if err != nil {
				ok = false
				continue
			}
			ok = ok && utf8.ValidString(text)
			scan(text, "")
		}
	}
	return ok
}

func inspectForm(body []byte, scan func(string, string)) bool {
	return inspectPairs(string(body), scan)
}

func inspectText(body []byte, scan func(string, string)) bool {
	if !utf8.Valid(body) {
		return false
	}
	scan(string(body), "")
	return true
}

// inspectJSONSuffix는 +json 문서를 검사한다. 예외가 없으므로 pointer를 지운다.
func inspectJSONSuffix(body []byte, scan func(string, string)) bool {
	return inspectJSON(body, func(value, _ string) { scan(value, "") })
}

// inspectLevel은 열려 있는 JSON 객체나 배열 하나다. 배열이면 keys가 nil이다.
type inspectLevel struct {
	keys  map[string]struct{}
	key   string
	value bool // 이름을 읽었고 그 값을 기다린다.
}

// inspectJSON은 문서 하나의 모든 이름과 문자열 값을 나온 순서대로 넘긴다.
// 한 객체 안의 중복 이름과 중첩·이름 수 한도 초과는 오류다.
func inspectJSON(body []byte, scan func(string, string)) bool {
	// Decoder는 잘못된 UTF-8을 대체 문자로 바꾸므로 먼저 확인한다.
	if !utf8.Valid(body) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber() // float64 범위를 넘는 정상 숫자를 오류로 만들지 않는다.
	var levels []inspectLevel
	keys := 0
	for {
		token, err := dec.Token()
		if err != nil { // 문서가 끝나기 전의 io.EOF도 오류다.
			return false
		}
		var top *inspectLevel
		if len(levels) > 0 {
			top = &levels[len(levels)-1]
		}
		text, isText := token.(string)
		if isText && top != nil && top.keys != nil && !top.value {
			keys++
			if _, exists := top.keys[text]; exists || keys > inspectKeyLimit {
				return false
			}
			top.keys[text] = struct{}{}
			top.key, top.value = text, true
			scan(text, "")
			continue
		}
		if isText {
			pointer := ""
			if len(levels) == 1 && top.keys != nil {
				pointer = "/" + inspectPointer.Replace(top.key)
			}
			scan(text, pointer)
		}
		if top != nil {
			top.value = false
		}
		switch token {
		case json.Delim('{'), json.Delim('['):
			if len(levels) == inspectDepthLimit {
				return false
			}
			level := inspectLevel{}
			if token == json.Delim('{') {
				level.keys = map[string]struct{}{}
			}
			levels = append(levels, level)
		case json.Delim('}'), json.Delim(']'):
			levels = levels[:len(levels)-1]
		}
		if len(levels) == 0 {
			_, err := dec.Token()
			return err == io.EOF
		}
	}
}
