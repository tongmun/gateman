package gateman

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

// 등록은 이미 승인된 읽기 경로의 수명만 제어한다. DB에서 받은 경로나 목적지는 사용하지 않는다.
type webRegistration struct {
	Version         string
	Digest          string
	openapi, policy string
	config          *pgx.ConnConfig
	expanded        *contract
	until           atomic.Pointer[time.Time]
}

func (w *webRegistration) active(base *contract, now time.Time) *contract {
	if w != nil {
		if limit := w.until.Load(); limit != nil && now.Before(*limit) {
			return w.expanded
		}
	}
	return base
}

var registrationDigest = regexp.MustCompile("^sha256:[a-f0-9]{64}$")

func loadRegistration(base *contract, dir string) (*webRegistration, error) {
	approval, err := os.ReadFile(filepath.Join(dir, "approved.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var w webRegistration
	if err != nil || json.Unmarshal(approval, &w) != nil || w.Version == "" || !registrationDigest.MatchString(w.Digest) {
		return nil, errServePolicy
	}
	spec, err := os.ReadFile(filepath.Join(dir, "openapi.yaml"))
	if err != nil {
		return nil, errServePolicy
	}
	policy, err := os.ReadFile(filepath.Join(dir, "authz.json"))
	if err != nil || !json.Valid(policy) {
		return nil, errServePolicy
	}
	w.openapi = fmt.Sprintf("sha256:%x", sha256.Sum256(spec))
	w.policy = fmt.Sprintf("sha256:%x", sha256.Sum256(policy))
	bootstrap, err := registryContract(base)
	if err != nil {
		return nil, errServePolicy
	}
	w.expanded, err = registeredContract(bootstrap, spec)
	if err != nil {
		return nil, errServePolicy
	}
	w.config, err = pgx.ParseConfig("host=postgres.postgres.svc port=5432 user=trman_web_gateman dbname=tongmun sslmode=verify-full sslrootcert=" + dir + "/ca.crt passfile=" + dir + "/pgpass")
	if err != nil || !ipStoreSecure(w.config.Host, w.config.TLSConfig) || len(w.config.Fallbacks) != 0 || w.config.Password == "" {
		return nil, errServeConfig
	}
	base.routes = bootstrap.routes // 리스너가 열리기 전에만 구성한다.
	return &w, nil
}

// 설치 관리자 자체는 등록 여부와 무관하게 허용한 조회 네 개만 다룬다.
func registryContract(base *contract) (*contract, error) {
	if base == nil {
		return nil, errServePolicy
	}
	c := &contract{routes: slices.Clone(base.routes)}
	for _, p := range []string{"/trman/", "/api/trman/catalog", "/api/trman/commands", "/api/trman/commands/status"} {
		if existing, _ := base.match(p); existing != nil {
			return nil, errServePolicy
		}
		op := map[string]any{}
		if p == "/api/trman/commands/status" {
			op["parameters"] = []any{map[string]any{"name": "service", "in": "query", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[a-z][a-z0-9-]{0,62}$"}}}
		}
		item, err := compilePathItem(map[string]any{}, p, map[string]any{"get": op})
		if err != nil {
			return nil, errServePolicy
		}
		c.routes = append(c.routes, item)
	}
	return c, nil
}

func registeredContract(base *contract, spec []byte) (*contract, error) {
	doc, ok := parseOpenAPI(spec)
	paths, _ := doc["paths"].(map[string]any)
	expected := map[string]string{"/certman/": "ReadPage", "/api/certman/commands": "CommandSet", "/api/certman/commands/status": "ReadStatus"}
	if !ok || len(paths) != len(expected) || base == nil {
		return nil, errServePolicy
	}
	var entries []any
	for path, id := range expected {
		item, _ := paths[path].(map[string]any)
		op, _ := item["get"].(map[string]any)
		if len(item) != 1 || op["operationId"] != id || op["requestBody"] != nil {
			return nil, errServePolicy
		}
		// 인증·추적 헤더는 통문이 나중에 채운다. 외부 입력은 전혀 없다.
		params, _ := op["parameters"].([]any)
		for _, p := range params {
			field, _ := p.(map[string]any)
			if field["in"] != "header" || (field["name"] != "X-Tongmun-Email" && field["name"] != "X-Tongmun-Trace-Id") {
				return nil, errServePolicy
			}
		}
		entries = append(entries, map[string]any{"path": path, "method": "GET", "kind": "http", "auth": "session"})
	}
	items, err := compileObserve(map[string]any{"x-yongol-observe": entries}, base.routes)
	if err != nil {
		return nil, errServePolicy
	}
	return &contract{routes: append(slices.Clone(base.routes), items...)}, nil
}

// 만료 시간은 DB의 남은 시간으로 얻고 네트워크 지연은 차감한다.
// 조회와 회신을 한 문장으로 묶어 이전 세대의 응답으로 새 등록을 열지 않는다.
const registerSQL = `
WITH candidate AS MATERIALIZED (
 SELECT name,token,least(30,extract(epoch from expires_at-statement_timestamp()))::float8 AS ttl
 FROM trman.web_desired WHERE name='certman' AND generation>0 AND token IS NOT NULL
 AND path='/certman/' AND api_path='/api/certman/' AND service='certman.certman.svc'
 AND version=$1 AND digest=$2 AND web->>'port'='8080'
 AND web->>'openapi_sha256'=$3 AND web->>'policy_sha256'=$4 AND expires_at>statement_timestamp()
), receipt AS (
 INSERT INTO trman.web_receipts(name,token,confirmed) SELECT name,token,true FROM candidate
 ON CONFLICT(name,observer) DO UPDATE SET token=excluded.token,confirmed=true
 RETURNING name,token
)
SELECT ttl FROM candidate JOIN receipt USING(name,token)`

func (w *webRegistration) renew(ctx context.Context) error {
	start := time.Now()
	c, err := pgx.ConnectConfig(ctx, w.config)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	var ttl float64
	err = c.QueryRow(ctx, registerSQL, w.Version, w.Digest, w.openapi, w.policy).Scan(&ttl)
	if err == nil {
		until := start.Add(time.Duration(ttl * float64(time.Second)))
		w.until.Store(&until)
	} else if errors.Is(err, pgx.ErrNoRows) {
		w.until.Store(nil)
		return nil
	}
	return err
}

func (w *webRegistration) watch(ctx context.Context, state *readiness) error {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		cycle, cancel := context.WithTimeout(ctx, 5*time.Second)
		if state.ok(cycle) {
			if w.renew(cycle) != nil && ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "trman_observation_error=1")
			}
		} else {
			w.until.Store(nil)
		}
		cancel()
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
