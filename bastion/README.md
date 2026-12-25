# 통문 바스티온의 웹 요청 차단

운영에 적용하지 않은 Linux용 설정이다. 기존 용골 `gateman serve`를 바스티온에서도 실행한다. 같은 실행 파일을 쓰지만 바스티온에는 DB 계정, WAF 권한, 통문 발급 키가 필요 없다.

## 연결 경계

1. 지정한 CloudFront 배포의 VPC Origin만 전용 원본으로 허용한다. 보안 그룹에는 CloudFront 서비스 관리 그룹을 지정한다. 다른 배포의 접근까지 구분하도록 배포별 비밀 헤더를 추가한다. 웹 포트를 공인 인터넷이나 VPC 전체에 허용하지 않는다.
2. 전용 Apache 2.4.47 이상에서 [httpd.conf](httpd.conf)를 포함한다. TLS 1.2 이상, Host 일치, 승인한 VPC Origin ENI 주소를 확인하고 웹 전용 Unix 소켓으로 넘긴다. mod_ssl, mod_authz_core, mod_authz_host, mod_proxy, mod_proxy_http, mod_reqtimeout이 필요하다. mod_remoteip와 다른 vhost, 별도 전역 접근 로그를 함께 쓰지 않는다. Apache는 시간대가 있는 시각과 최종 상태 코드만 기록한다. 바스티온과 GateMan은 처리 결과를 정수로 집계한다. 요청 ID·주소·경로·본문·쿠키·인증 헤더는 기록하지 않는다. 요청 전 TLS 오류나 개별 요청의 거절 사유를 이 로그만으로 추적할 수 없다.
3. 바스티온의 `gateman serve`가 배포 증명, 국가, 접속자 주소와 차단 목록을 확인한다. 허용한 요청만 웹 전용 루프백 18444로 전달한다. 고정된 서버 이름 `jw.tongmun.com`과 전용 CA로 GateMan 서버 인증서를 검증하고 TLS 1.3으로 다시 암호화한다. 서버가 바스티온의 인증서를 요청하지 않으면 HTTP 전송 전에 접속을 중단한다.
4. SSH 역방향 터널의 집 쪽 목적지는 통문용 GateMan의 HTTPS 8444 한 곳으로 제한한다. GateMan에서 `ip.json`과 전용 클라이언트 CA, 바스티온 인증서 지문 고정을 활성화해야 한다. GateMan은 정책·장부를 즉시 집행하고 통문 원본을 다시 인증한다. 연결 실패 시 원본 직통으로 우회하지 않는다. GateMan의 실서비스 대상 제한은 터널 클라이언트 격리와 NetworkPolicy로도 확인한다.
5. 기기 mTLS 8443은 이 HTTP 경로에 넣지 않는다. 기존 기기용 터널과 키, 인증서, 리스너를 공유하지 않는다. WS 업그레이드 뒤 프레임과 이미 열린 세션의 인가는 통문이 맡는다.

## 신뢰할 설정

| 위치 | 준비할 값 |
|---|---|
| httpd의 `TM_LISTEN` | 전용 사설 주소와 원본 TLS 포트. 전체 주소 바인딩 금지 |
| `TM_CF_PEERS` | VPC Origin의 확인된 ENI 주소만 공백으로 구분. 변경 전 다시 대조한다. |
| `TM_TLS` | 원본 서버 인증서 `server.crt`와 개인 키 `server.key`가 있는 전용 폴더 |
| `TM_WEB_SOCKET` | `/run/gateman/web/bastion.sock` |
| `TM_STATUS_LOG` | 접근을 제한하고 순환하는 전용 상태 로그 경로 |
| `/etc/gateman/entry.json` | [entry.json](entry.json)과 정확히 같은 네 항목 |
| `/etc/gateman/shared.cidr` | GateMan의 `excludedCIDRs`와 같은 정규 CIDR을 공백으로 구분. 터널·바스티온·공유 프록시·CloudFront 주소 범위를 빠짐없이 넣고 변경 시 양쪽 모두 갱신한다. 비어 있으면 기동하지 않는다. |
| `/run/gateman/tls/` | GateMan 전용 클라이언트 `tls.crt`, `tls.key`, 서버 검증용 `ca.crt`. 원본 비밀 `origin.token`은 별도 난수 32바이트의 64자리 hex, 파일 권한 0600 또는 전용 그룹 0640. 값은 저장소에 두지 않는다. |
| `/var/lib/gateman/` | 바스티온 프로세스 전용 0700, 암호화 디스크. 전체 목록과 임시 파일은 0600으로 쓴다. 일반 로그나 백업용 원문으로 반출하지 않는다. |

CloudFront가 뷰어가 보낸 동명 신원 헤더를 제거하고 `CloudFront-Viewer-Address`와 `CloudFront-Viewer-Country`를 직접 생성하도록 원본 요청 정책을 구성한다. `X-TM-Origin`은 배포별 원본 사용자 지정 헤더로 덮어쓴다. 세 값이 각각 하나여야 한다. 국가가 KR이 아니거나 누락된 경우, IP와 포트를 구분할 수 없는 경우, 사설·특수·공유 주소는 403으로 끝낸다. IPv6는 대괄호가 있는 주소와 포트 형식만 허용한다. 실제 배포의 IPv6 형식은 개방 전에 확인한다. X-Forwarded-For나 소켓 상대 주소로 대체하지 않는다. 내부 신원 및 전달 헤더를 제거하고 새 `X-GateMan-Viewer-IP` 한 개만 넣는다.

캐시와 오류 캐시 TTL을 모두 0으로 설정한다. 인증 응답을 공유하지 않는다. Host, Authorization, 쿼리, WebSocket 핸드셰이크 헤더와 원래 Origin·Cookie 유무를 보존한다. HTTP/1.1을 사용한다. tongctl 전용 `/ws`는 Origin·Cookie·쿼리가 있으면 거절하며 브라우저 `/ws/{service}`는 같은 출처를 요구한다. CloudFront에서 Origin·Cookie를 지워 검사 결과를 바꾸면 안 된다.

## 목록 수신과 복구

[sshd.conf](sshd.conf)는 기존 SSH 포트에 추가할 제한 사항이다. 기존 관리·기기 계정과 별개인 `tm-web`과 `tm-sync` 전용 공개키, 잠긴 비밀번호, 셸 금지, 클라이언트의 호스트 키 고정 및 전달 실패 시 종료가 필요하다. 구성은 계정이나 키를 만들지 않는다. 두 역할의 키를 재사용하지 않는다.

- `/run/gateman`은 root가 소유하고 그룹·기타 사용자 쓰기를 금지한다. 하위 `web`과 `sync` 폴더는 바스티온 프로세스 소유, 각각 Apache 전용 그룹과 동기화 전용 그룹, 모드 2750으로 분리한다. umask 0077에서 시작한다. Unix 소켓은 0660이다. 동기화 계정에는 웹 소켓과 키 디렉터리 권한을 주지 않는다. 강제 종료 뒤에는 서비스 관리자가 죽은 프로세스의 런타임 소켓만 정리하도록 구성해야 한다. 실행 중인 소켓을 덮어쓰지 않는다.
- GateMan의 `/run/gateman/sync/bastion.sock`을 SSH 로컬 Unix 전달로 `tm-sync`의 chroot 내부 `/sync/bastion.sock`에 연결한다. 집 쪽 소켓에는 해당 GateMan만 접근할 수 있어야 한다. 수신자는 Linux SO_PEERCRED로 지정 UID를 확인한다. 프록시 관리 API나 외부 관리 포트를 열지 않는다.
- 한 연결에 LF를 포함해 1 MiB 이내의 JSON 한 줄을 보낸다. site는 통문 호스트 하나, revision은 1부터 증가하는 정수, entries는 정규 IP와 만료 Unix 초인 ip·until 쌍의 배열이다. 최대 10,000건이며 빈 배열은 전체 해제다. 쓰기와 디렉터리 동기화가 끝나야 같은 revision으로 응답한다. 이전 세대와 같은 세대의 내용 변경은 거절한다. 이미 만료된 항목만 빠졌거나 순서만 달라진 재시도는 허용한다.
- 1·2·4·8·16·32분과 이후 모든 단계가 바스티온에 적용된다. WAF의 32분 이상 승격은 GateMan에서 별도로 처리한다. 24시간 상한과 시계 오차 5초는 격리 시험 가정이다. 송신 시점을 기준으로 기한을 연장하지 않는다. 차단 중 재요청은 403이며 장부를 변경하지 않는다.
- 최초 수신 전과 재시작 직후, 마지막 정상 동기화에서 3분이 지나면 미차단 요청은 503이다. 복원한 목록에서 차단 기간이 남은 요청은 계속 403이다. 손상된 파일 또는 새 공유 주소 제외 범위와 충돌하는 저장본은 자동 폐기하지 않고 기동을 중단한다. 송신자와 저장 세대를 대조하고 운영자 승인 아래 최신 장부로 복구한다. 잘못된 높은 세대나 키 유출도 같은 절차로 처리한다. 동기화 오류 자체를 IP 위반으로 올리지 않는다.

## 집 PC 직통 차단

[wsl.rules](wsl.rules)는 WSL에서 두 통문 NodePort의 비루프백 직통 TCP만 DNAT 전에 거절한다. IPv4·IPv6 양쪽에 기존 정책을 비우지 않고 한 번씩 적용하는 자료다. 적용 전 다른 파드가 노드 주소에 의존하지 않는지 검토한다. 외부 사용자 주소 목록을 방화벽에 넣지 않는다. 시험은 분리된 네트워크 네임스페이스에서만 했다. 실제 Windows·WSL 경계와 CNI의 집행, SSH chroot와 호스트 키, CloudFront 출처, 인증·철회는 운영에서 검증하지 않았다.
