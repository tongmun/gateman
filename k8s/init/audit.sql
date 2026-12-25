-- 비공개판 전용. gateman-ip.sql을 적용한 뒤 같은 role 변수로 관리자가 준비한다.
\set ON_ERROR_STOP on
BEGIN;
CREATE TABLE :"role".gate_audit (
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    decision integer NOT NULL CHECK (decision = 0 OR decision BETWEEN 400 AND 599)
);
GRANT INSERT (decision) ON :"role".gate_audit TO :"role";
COMMIT;
