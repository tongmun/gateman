-- 사이트 하나의 임시 IP 방어 장부를 준비한다. GateMan을 띄우기 전에 DB 관리자가 psql로 한 번 실행한다.
--   psql -v role=<이미 만든 사이트 전용 계정> -f k8s/gateman-ip.sql
-- schema 이름은 계정 이름과 같다. 계정은 만들지 않으며, 계정이 없거나 schema가 이미 있으면 전체를 되돌리고 멈춘다.
-- schema와 테이블은 실행한 관리자가 소유한다. 전용 계정은 구조를 바꿀 수 없다.
\set ON_ERROR_STOP on

BEGIN;

CREATE SCHEMA :"role";
REVOKE ALL ON SCHEMA :"role" FROM PUBLIC;

CREATE TABLE :"role".ip_sites (
    site     text   PRIMARY KEY CHECK (octet_length(site) BETWEEN 1 AND 253),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0)
);

-- 시각은 UTC Unix 초, 기간은 초다.
CREATE TABLE :"role".ip_blocks (
    site     text    NOT NULL REFERENCES :"role".ip_sites (site),
    ip       inet    NOT NULL CHECK (masklen(ip) = CASE family(ip) WHEN 4 THEN 32 ELSE 128 END),
    until    bigint  NOT NULL CHECK (until > 0),
    duration bigint  NOT NULL CHECK (duration BETWEEN 60 AND 86400), -- 이번 차단을 확정할 때의 기간
    revision bigint  NOT NULL CHECK (revision > 0),                  -- 이번 차단을 만든 세대
    active   boolean NOT NULL,                                       -- 거짓이면 다음 단계를 정하려고 남긴 기록
    PRIMARY KEY (site, ip)
);

CREATE INDEX ip_blocks_until ON :"role".ip_blocks (site, active, until);

GRANT USAGE ON SCHEMA :"role" TO :"role";
GRANT SELECT, INSERT (site), UPDATE (revision) ON :"role".ip_sites TO :"role";
GRANT SELECT, INSERT, UPDATE, DELETE ON :"role".ip_blocks TO :"role";

COMMIT;
