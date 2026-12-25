package gateman

import (
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestRegistration(t *testing.T) {
	base, err := registryContract(&contract{})
	if err != nil {
		t.Fatal(err)
	}
	spec := []byte(`{"openapi":"3.1.0","paths":{"/certman/":{"get":{"operationId":"ReadPage"}},"/api/certman/commands":{"get":{"operationId":"CommandSet"}},"/api/certman/commands/status":{"get":{"operationId":"ReadStatus"}}}}`)
	if path := os.Getenv("GATEMAN_TEST_CERTMAN_SPEC"); path != "" {
		spec, err = os.ReadFile(path)
		if err != nil {
			t.Fatal("시험 명세 없음")
		}
	}
	expanded, err := registeredContract(base, spec)
	if err != nil {
		t.Fatal(err)
	}
	w := &webRegistration{expanded: expanded}
	now := time.Now()
	if w.active(base, now) != base {
		t.Fatal("등록 전")
	}
	until := now.Add(10 * time.Second)
	w.until.Store(&until)
	if w.active(base, now) != expanded || w.active(base, until) != base {
		t.Fatal("임대 경계")
	}
	for _, tc := range []struct {
		path                        string
		enabledBefore, enabledAfter bool
	}{
		{"/trman/", true, true}, {"/api/trman/catalog", true, true}, {"/api/trman/commands", true, true},
		{"/api/trman/commands/status?service=certman", true, true}, {"/api/trman/commands/status", false, false},
		{"/api/trman/change", false, false}, {"/certman/", false, true}, {"/api/certman/commands", false, true},
		{"/api/certman/commands/status", false, true}, {"/certman/?other=1", false, false},
	} {
		for c, expected := range map[*contract]bool{base: tc.enabledBefore, expanded: tc.enabledAfter} {
			r := httptest.NewRequest("GET", tc.path, nil)
			if got := enforcedIssue(c, r, nil, false); (got == contractOK) != expected {
				t.Errorf("%s: %v", tc.path, got)
			}
			r.Method = "POST"
			if enforcedIssue(c, r, nil, false) == contractOK {
				t.Error("조회만 허용")
			}
		}
	}
	if _, err := registeredContract(expanded, spec); err == nil {
		t.Error("중복 등록")
	}
}
