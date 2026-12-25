package gateman

import (
	"mime"
	"net/http"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
)

var (
	// htmlCompared는 "<우변" 뒤가 끝이거나, && 또는 ||로 이어진 완전한 비교뿐인 꼬리다. 항은 단순 식별자와 숫자다.
	htmlCompared = regexp.MustCompile(`^<([\pL\pN_]+)(?:\s*(?:&&|\|\|)\s*[\pL\pN_]+\s*(?:===?|!==?|<=?)\s*[\pL\pN_]+)*\s*$`)
	// htmlKorean은 "<b이면 줄인다"처럼 우변에 한글이 붙고 그 뒤가 한글 문장뿐인 꼬리다.
	htmlKorean = regexp.MustCompile(`^<([\pL\pN_]*\p{Hangul})[\s\p{Hangul}.,!?]*$`)
)

// hasHTML은 태그, 닫는 태그, 주석, doctype과 끝나지 않은 태그가 있는지 본다. 값은 고치지 않는다.
func hasHTML(value string) bool {
	z := html.NewTokenizer(strings.NewReader(value))
	read := 0
	for {
		switch z.Next() {
		case html.TextToken:
			read += len(z.Raw())
		case html.ErrorToken:
			// 태그 도중에 끝나면 그 태그는 토큰으로 나오지 않고 남는다.
			return read < len(value) && !htmlComparison(value[:read], value[read:])
		default:
			return true
		}
	}
}

// htmlComparison은 끝나지 않은 태그로 읽힌 tail이 a<b 같은 비교인지 본다.
// 왼쪽 항이 바로 붙어 있고, 꼬리 전체가 비교식이고, 오른쪽 항이 능동 요소의 이름이 아니어야 한다.
// 공백 뒤에 논리 연산자 없이 이어지는 이름은 연산자가 붙어 있어도 속성으로 본다.
func htmlComparison(left, tail string) bool {
	last, _ := utf8.DecodeLastRuneInString(left)
	if !unicode.IsLetter(last) && !unicode.IsDigit(last) && !strings.ContainsRune("_)]", last) {
		return false
	}
	match := htmlCompared.FindStringSubmatch(tail)
	if match == nil {
		match = htmlKorean.FindStringSubmatch(tail)
	}
	return match != nil && !htmlActive(strings.ToLower(match[1]))
}

// htmlActive는 스크립트를 실행하거나, 외부 자료를 불러오거나, 뒤따르는 내용의 해석을 바꾸는 요소인지 본다.
func htmlActive(name string) bool {
	switch name {
	case "script", "style", "iframe", "frame", "frameset", "object", "embed", "applet",
		"img", "image", "svg", "math", "video", "audio", "source", "link", "meta", "base",
		"html", "head", "body", "form", "input", "button", "select", "textarea",
		"template", "noscript", "title", "xmp", "plaintext", "marquee":
		return true
	}
	return false
}

// permittedHTML은 요청의 경로, 메서드, 매체 형식에 맞는 명세가 HTML을 허용한 본문 필드를 가리는 함수를 돌려준다.
// 함수는 필드의 RFC 6901 포인터를 받는다. 허용한 필드가 없으면 nil이다.
func (c *contract) permittedHTML(r *http.Request) func(string) bool {
	if c == nil || r == nil || r.URL == nil {
		return nil
	}
	item, _ := c.match(r.URL.EscapedPath())
	if item == nil {
		return nil
	}
	op, ok := item.operations[r.Method]
	if !ok || op.body == nil || len(op.body.html) == 0 {
		return nil
	}
	types := r.Header.Values("Content-Type")
	if _, issue := op.body.match(types); issue != contractOK {
		return nil
	}
	// 같은 작업의 +json 형식에는 예외가 없다.
	if media, _, err := mime.ParseMediaType(types[0]); err != nil || media != bodyHTMLMedia {
		return nil
	}
	permitted := op.body.html
	return func(pointer string) bool { return permitted[pointer] }
}
