# PolicyDrop 설계

## 연결 방향과 롱 폴링

```
 [관리 PC]                                   [관리할 PC]
 PolicyDrop.Server (서비스)                 PolicyDrop.Agent (서비스, LocalSystem)
   HTTP :8737  ── /            대시보드
               ── /api/ui/*    대시보드 API (세션 쿠키 + CSRF)
               ── /api/agent/* ◀────────── 에이전트가 먼저 연결 (POST)
   UDP  :8738  ◀── "PDDISCOVER1" 방송 ──── 서버 주소를 모를 때
               ──▶ "PDSERVER1 8737"
```

- 에이전트는 `POST /api/agent/sync`를 되풀이합니다. 보낼 것(상태·기록·결과·확인)이 없으면 `Wait = true`로 보내고, 서버는 명령이 생기거나 25초가 지날 때까지 답을 미룹니다. 그래서 명령은 보통 1초 안에 전달됩니다.
- 에이전트 쪽에서 보낼 것이 생기면(검사가 끝남 등) 기다리던 요청을 끊고 바로 다시 보냅니다.
- 서버는 명령을 **확인(Ack)받을 때까지 매번 다시** 보내고, 에이전트는 이미 처리한 명령 ID(최근 300개)를 무시합니다. 그래서 응답이 중간에 끊겨도 명령을 잃거나 두 번 실행하지 않습니다.
- 명령 상태: `pending`(대기) → `sent`(응답에 실음) → `running`(에이전트가 확인) → `done` / `failed`. 15분 안에 확인되지 않으면 `expired`, 실행 중으로 12시간이 지나도 `expired`.
- 정책을 저장할 때 그 에이전트 버전(`PolicyAgentVersion`)도 기록합니다. 업데이트 뒤 버전이 다르면 정책 버전을 0으로 보고해 정책 전체를 다시 받습니다. 예전 에이전트는 모르는 정책 항목을 버리고 저장하기 때문입니다.
- 정책: 에이전트는 매 요청에 지금 가진 정책 ID·버전을 싣습니다. 서버의 지정과 다르면 응답에 `PolicyState = "set"`(정책 전체) 또는 `"none"`(해제)이 붙습니다.

## 등록

1. 관리자가 대시보드에서 등록 코드(12자 Crockford Base32, 60비트, 유효 기간·사용 횟수 제한)를 만듭니다.
2. 에이전트: ECDH P-256 키 쌍, `nonceA`(16바이트)를 만들고 보냅니다.
   `Mac = HMAC(code, "enroll-req", 에이전트 공개키, nonceA, 호스트 이름, MachineGuid)`
3. 서버: 유효한 코드 중 MAC이 맞는 것을 찾고(없으면 403), 자기 키 쌍과 `nonceS`, `agentId`를 만들어 답합니다.
   `Mac = HMAC(code, "enroll-resp", 에이전트 공개키, 서버 공개키, nonceA, nonceS, agentId)`
4. 양쪽: `Z = ECDH`, `K = HMAC(Z, "session", code, nonceA, nonceS, agentId)`, `encKey = HMAC(K, "enc")`, `macKey = HMAC(K, "mac")`.

- 엿듣기만 하는 사람은 `Z`를 알 수 없습니다. 코드를 모르는 중간자는 공개키를 바꿔 끼우면 MAC이 맞지 않습니다.
- MachineGuid와 컴퓨터 이름이 모두 같은 PC가 다시 등록하면 이름·정책을 이어받고 이전 항목을 지웁니다. 복제한 이미지는 MachineGuid가 같으므로 이름까지 봅니다.
- 등록 시도는 IP당 1분에 10번까지 받습니다.

## 메시지 봉인

```
[1 버전][8 시각 ms (보낸 쪽 시계)][16 nonce][16 IV][AES-256-CBC 암호문][32 HMAC-SHA256]
MAC = HMAC(macKey, label, context, 앞부분 전체)
  요청: label "req",  context = agentId + "|" + 경로
  응답: label "resp", context = 요청의 nonce   → 응답을 다른 요청에 끼워 넣을 수 없음
```

- MAC을 먼저 확인한 뒤 복호화합니다 (encrypt-then-MAC).
- **재전송 막기**: 서버는 에이전트마다 본 nonce를 기억하고, 지금까지 본 가장 늦은 시각보다 10분 넘게 앞선 메시지는 거부합니다. 기준이 보낸 쪽 시계이므로 PC끼리 시계가 달라도 동작합니다. 가장 늦은 시각은 저장되어 서버를 다시 시작해도 이어집니다.
- 서버가 모르는 에이전트·서명 불일치·재전송은 401입니다. 에이전트는 401을 받아도 아무것도 되돌리지 않고 기록만 남긴 채 천천히 다시 시도합니다 (위조된 401로 보호를 바꾸게 할 수 없도록).
- 등록 해제는 서명된 `unenroll` 명령으로만 합니다. 에이전트는 결과를 보낸 뒤 되돌리기 → 키 삭제 → 서비스 삭제 순으로 처리합니다.

## 대시보드 보안

- 비밀번호: PBKDF2-SHA256 200,000회. 처음 설정은 서버 PC(loopback)에서만 할 수 있습니다.
- 로그인 실패는 IP당 5분에 5번까지. 세션은 HttpOnly·SameSite=Strict 쿠키로, 4시간 동안 쓰지 않거나 12시간이 지나면 끝납니다. 비밀번호를 바꾸면 모든 세션을 끊습니다.
- 모든 POST에 `X-PD-CSRF` 헤더(세션별 값)가 필요하고, `Origin`이 있으면 같은 주소여야 합니다.
- `Host` 헤더가 localhost, 컴퓨터 이름, 이 PC의 IP가 아니면 421로 거부합니다 (DNS 리바인딩).
- 기본으로 loopback에서만 대시보드를 엽니다. 다른 PC에서 열려면 설정에서 허용해야 합니다.
- CSP `default-src 'self'` (인라인 스크립트·스타일 없음), `X-Frame-Options: DENY`, `no-store`. 에이전트가 보낸 문자열은 모두 이스케이프해 표시합니다.
- 관리 동작(로그인, 명령, 정책, 등록 코드, 설정)은 `audit.jsonl`에 IP와 함께 남습니다.

## 에이전트 동작 (10초 점검)

1. **끄기 복구**: 서버 명령으로 끈 기간이 지났으면 실시간 보호를 켭니다. 다시 켤 시각은 끌 때 바로 저장하므로 재부팅 뒤에도 지킵니다. 시간 제한 제외도 같은 방식으로 지울 시각이 지나면 지웁니다 (그 사이 정책에 들어간 항목이면 지우지 않고 정책 소유로 넘김).
2. **이벤트**: Defender Operational 로그(1116, 1117, 1001, 1005, 2001, 5000, 5001, 5007)에서 새 항목을 읽습니다. 에이전트가 2분 안에 직접 한 같은 변경은 "외부"로 보지 않습니다. 처음 실행할 때는 지금 시점부터 읽습니다.
3. **정책**: 받았을 때 바로, 그 뒤 5분마다 적용합니다. 문제는 코드(`excl.fail|…`, `locked|…`, `rtp.loop` 등)로 보내고 대시보드가 문구로 바꿉니다.
4. **상태**: 모아서 바뀌었으면 바로, 아니면 5분마다 보냅니다. 위협 목록(최근 20건)은 1분마다, 또는 위협 이벤트·위협 명령 뒤에 바로 다시 읽습니다.

### 정책이 바꾼 것 되돌리기

| 대상 | 기억하는 것 | 정책에서 빠지면 |
| --- | --- | --- |
| 검사 제외, 랜섬웨어 보호 허용 앱 | 정책이 **넣은** 항목 (`Owned`, `OwnedCfaApps`) | 그 항목만 지움. 원래 있던 항목은 소유하지 않으므로 그대로 |
| PUA·랜섬웨어 보호·네트워크 보호·CPU 한도·이동식 드라이브 | 처음 바꾸기 전 값 (`PrefOriginals`) | 원래 값으로 (원래 값을 못 읽었으면 그대로 둠) |
| ASR 규칙 | 처음 바꾸기 전 동작, 없던 규칙이면 "없음" (`OwnedAsr`) | 원래 동작으로, 없던 규칙은 지움 |

- 조직 정책이 정한 값은 바꾸지 않고 `locked|…`, `asr.locked|…`로 알립니다. 바꾼 뒤 다시 읽어 그대로면 `pref.nochange|…`, `asr.nochange|…`.
- 에이전트 해제·제거(`--uninstall`, 다시 `--install`)는 위 표의 모든 것과 시간 제한 제외를 되돌립니다.

### 정책 밖 제외 자동 제거 (`StrictExclusions`)

- 허용: 정책 항목, 정책이 넣은 것, 시간 제한 제외, 대시보드에서 기간 없이 넣은 것(`ServerExcl`), 조직 정책(GPO `Exclusions\*` 값 이름, MDM `Excluded*`)이 넣은 것.
- 그 밖의 제외는 지우고 `excl.guard` 기록(Detail = 의심 이유)을 남깁니다. 제외 목록을 읽을 수 없으면(조직 정책이 숨김) `guard.hidden` 문제로 알립니다.
- `EventLogWatcher`로 5007(설정 변경)·1116·1117을 실시간으로 받아, 외부 제외 추가가 보이면 그 점검에서 바로 정책을 돌립니다 (평소에는 5분마다).
- 끝 공백 경로("C:\Windows ")는 비교 함수가 공백을 잘라 진짜 폴더와 같아 보이므로, 글자 그대로 같을 때만 허용합니다. 대시보드에서 지울 때도 값을 자르지 않고 그대로 보냅니다.

### 의심 제외·감염 흔적

- `ExclusionRisk.Check`: space(경로 조각 끝 공백·점) / usb / root / wild / system(Windows 폴더 아래) / lolbin(시스템 도구 프로세스) / ext(실행 파일 확장자).
- `Ioc.Find`: 시스템 드라이브 맨 위에서 이름 끝이 공백·점인 폴더. .NET 경로 함수는 끝 공백을 잘라 버리므로 `\\?\` 경로로 `FindFirstFileW`를 직접 부릅니다. 위협 목록과 함께 1분마다 확인합니다.

### 위협·오프라인 검사

- `threat.clean`: `MSFT_MpThreat.Remove()` (= `Remove-MpThreat`, 활성 위협 모두). 긴 작업으로 따로 돌립니다.
- `threat.restore`: `MpCmdRun.exe -Restore -Name "<위협>" -All` (최신 플랫폼 폴더의 MpCmdRun). 인자에 들어가므로 서버와 에이전트 모두 따옴표·줄바꿈을 거부합니다.
- `scan.offline`: 결과를 서버에 보낸 **뒤** `MSFT_MpWDOScan.Start()`를 부릅니다 (PC가 곧 다시 시작). 명령 만료(15분)가 있어 오래 꺼져 있던 PC가 켜지자마자 다시 시작되는 일은 없습니다.

## 저장

- 서버: `config.json`, `agents.json`, `policies.json`, `commands.json`, `groups.json`은 바뀌면 2초 안에 임시 파일에 쓴 뒤 바꿔 끼웁니다. `events.jsonl`, `audit.jsonl`은 줄 단위로 덧붙이고 10MB가 넘으면 `.old.jsonl`로 돌립니다. 메모리에는 최근 기록 5,000개만 둡니다.
- 에이전트: `agent.json` 하나. 보내지 못한 기록은 최대 500개까지 쌓아 둡니다.
- 두 폴더 모두 상속을 끊고 SYSTEM과 Administrators만 접근하게 합니다.

## 그룹과 정책 물려받기

- `GroupRecord { Id, Name, ParentId, PolicyId }` (`groups.json`). `PolicyId`: null = 물려받음, `"-"` = 정책 없음, 그 밖 = 정책.
- `AgentRecord.PolicyId`도 같은 뜻 (직접 지정). `AgentRecord.GroupId`: null = 미분류.
- 최종 정책은 서버가 계산합니다 (`Groups.Effective`): PC 직접 → 그룹 → 위 그룹 순서로 처음 null이 아닌 값. 에이전트는 바뀌지 않고, 계산된 정책 하나만 받습니다.
- 그룹·정책·지정이 바뀌면 모든 에이전트의 롱 폴링을 깨워 바로 전달합니다.
- 검사: 이름 1~60자(`/` 없음), 같은 위 그룹 아래 이름 중복 금지, 자기 아래로 옮기기 금지, 깊이 8단계.

## 서버 주소 알리기

- 서버는 동기화 응답에 `Servers`(최대 12개 "호스트:포트")와 `ServersTag`(목록의 SHA-256 앞 16자)를 싣습니다. 에이전트가 요청에 같은 표식을 보내면 목록은 다시 보내지 않습니다.
- 목록 = 관리자가 넣은 주소 + (켜져 있으면) 서버 PC 이름과 지금 IPv4. IP 목록은 30초마다 다시 읽습니다.
- 에이전트는 `KnownServers`로 저장하고, 연결이 3번(그 뒤 3번마다) 실패하면 설치 때 주소 → 알려 받은 주소 → UDP 검색 순서로 시도합니다. 서명된 동기화가 성공한 주소만 `LastGoodServer`가 됩니다.

## 자동 업데이트

- 서버: 서버 exe 옆 `PolicyDrop.Agent.exe`의 파일 버전·SHA-256·크기 (파일이 바뀔 때만 다시 계산). 에이전트 버전보다 새롭고, 자동 업데이트가 켜졌거나 그 PC에 요청(`UpdateRequested`)이 있으면 응답에 `Update`를 싣습니다. 에이전트가 그 버전 이상을 보고하면 요청을 지웁니다.
- 에이전트: 버전이 더 높고 해시 형식이 맞을 때만 받아들임 → `/download/PolicyDrop.Agent.exe`를 평문으로 받아 크기·SHA-256·파일 버전 확인 → `%ProgramData%\PolicyDrop\Agent\update`(SYSTEM·관리자만)에 두고 `--self-update`로 실행. 그 프로세스가 `ServiceTool.UpdateFiles`로 서비스를 멈추고 바꾸고 시작하며, 실패하면 `.old`로 되돌립니다.
- `--self-update`는 서비스(비대화형)에서 실행되므로 `Main`에서 서비스 실행보다 먼저 봅니다.
- 같은 버전은 1시간에 한 번만 시도합니다. `--run` 콘솔 실행 중에는 업데이트하지 않습니다.

## 로컬 그룹 정책

- 서버: `Admx`가 `%windir%\PolicyDefinitions\*.admx`와 `<언어>\*.adml`(없으면 en-US)을 읽어 분류·정책·요소·화면 정의를 만듭니다 (언어별로 한 번, 약 0.3초). `class="User"` 정책은 뺍니다.
- `Admx.Compile(정책, 상태, 옵션)` → `RegEntry` 목록. 사용: `enabledValue`(없으면 DWORD 1) + `enabledList` + 요소. 사용 안 함: `disabledValue`(없으면 DWORD 0) + `disabledList`, 요소 값은 `**del.`, 목록 요소는 `**delvals.`. 요소: boolean / decimal(범위) / longDecimal / text / multiText / enum / list(explicitValue·valuePrefix·additive).
- 정책을 저장할 때 서버가 `GpoSetting(Id, State, Values)`마다 다시 컴파일하고, 대시보드가 보낸 `Entries`는 버립니다.
- 에이전트: `PolPlan.Apply(파일, 원하는 항목, 소유 기록)` — 소유하지 않은 항목은 그대로, 정책에서 빠진 항목은 처음 바꾸기 전 항목(`OwnedPol.Prev`)으로, 원하는 항목은 끝에 (같은 키의 `**delvals.`는 그 키의 값보다 앞에). 바뀌었으면 `Registry.pol`을 원자적으로 쓰고 `gpt.ini`의 컴퓨터 버전(낮은 16비트)을 올리고 레지스트리 정책 CSE `{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}`를 확장 목록에 넣은 뒤 gpupdate.
- 이 PC의 실제 Registry.pol(21개 항목)로 읽기·쓰기가 바이트 단위로 같은 것을 확인했습니다.

## 승인 대기 (이미지 배포)

- 등록 코드에 `RequireApproval`, `GroupId`, 만료 없음(`Expires = long.MaxValue`)을 둘 수 있습니다. 등록 자체는 지금까지와 같은 코드+ECDH 방식이라, 코드가 양쪽을 확인합니다.
- 승인이 필요한 코드로 등록한 `AgentRecord`는 `Pending = true`. 동기화는 받지만 응답에는 `Pending = true`만 있고 명령·정책(`PolicyState = "same"`)·업데이트가 없습니다. 상태는 저장하고(승인 화면에 OS·사용자 표시), 기록·명령 결과는 버립니다. 개요의 PC 목록·대수에서 빠지고, 명령 API도 대기 PC는 건너뜁니다.
- 승인(`enroll/approve`)하면 `Pending = false`로 바꾸고 롱 폴링을 깨워 바로 정책을 받게 합니다. 거부(`enroll/reject`)는 목록에서 지워 이후 401.
- 같은 PC(이름+MachineGuid)를 승인 필요 코드로 다시 등록하면 다시 대기합니다 (이름·MachineGuid는 비밀이 아니므로 승인을 이어받지 않음).
- 에이전트 `--image`: 설치할 때의 컴퓨터 이름(`ImageHost`)과 지금 이름이 같으면 등록하지 않습니다. 이미지로 복제한 PC는 이름이 바뀌므로 그때 각자 키를 만들어 등록합니다.

## 하드웨어 ID (1.6.1)

- 에이전트 `HardwareInfo.Id` = `uuid:<SMBIOS UUID>` (Win32_ComputerSystemProduct). 비었거나 모두 0/F, 흔한 자리 표시 값(`03000200-0400-0500-0006-000700080009`)이면 `mac:<가장 작은 메인보드 랜 카드 MAC>`. 랜 카드는 `PNPDeviceID`가 `PCI\`로 시작하는 것만 (USB 동글·가상·블루투스 제외 — USB 랜 동글은 PC 사이를 옮겨 다닐 수 있음).
- 등록 요청에 `HardwareId`, `Macs`를 실어 보내고, `HardwareId`는 등록 MAC(`enroll-req-hw`)에 포함. 서버는 요청에 hwid가 있을 때만 새 방식으로 확인하므로 예전 에이전트도 그대로 등록됨.
- `SamePc`: 양쪽 모두 hwid가 있으면 hwid만 비교 (이름·MachineGuid 무시). 아니면 예전 규칙(MachineGuid + 이름). 예전 레코드는 1.6.1 에이전트의 상태 보고(`AgentStatus.HardwareId`)로 hwid가 채워짐.
- 이미지 모드: `--install --image` 때 `ImageUuid`, `ImageMacs`를 저장. 양쪽 UUID가 있으면 UUID로, 아니면 MAC 목록이 겹치는지로, 둘 다 없으면 컴퓨터 이름으로 판단.

## 다른 백신 사용 PC (1.6.3)

- 다른 백신이 Windows 보안 센터에 등록되면 디펜더는 수동 모드/꺼짐으로 내려가고, ASR 규칙 쓰기는 "일반 오류"로 실패합니다.
- 에이전트는 `MSFT_MpComputerStatus.AMRunningMode`("Normal"만 주 백신)와 `root\SecurityCenter2` `AntiVirusProduct`(켜진 것, 디펜더 제외)를 1분마다 읽습니다. 모드를 못 읽으면 다른 백신이 켜져 있는지로 판단.
- 디펜더가 꺼져 있으면 ASR은 시도하지 않고(소유 기록도 그대로) 문제 `def.off.asr|<백신 이름>` 하나만 남깁니다. 다른 백신을 지우면 다음 확인 때 적용.
- 상태 `DefenderMode`, `DefenderInactive`, `OtherAv`. 대시보드는 실시간 보호 칸에 "디펜더 꺼짐 — 다른 백신 사용"(빨간 경고 아님), 정책 칸에 "디펜더 꺼짐 — ASR 미적용"을 보여줍니다.

## USB 연결 검사·SmartScreen (1.6.4, DefenderTray에서 옮김)

- `Policy.UsbScan`: 틱(10초)마다 미디어가 든 이동식 드라이브 목록을 보고, 처음 보는 드라이브를 사용자 지정 검사(`Submit(scan custom, by "usb")`)로 돌립니다. 다른 긴 작업 중이면 다음 틱에. 뺀 드라이브는 목록에서 지워 다시 꽂으면 다시 검사. 서비스 시작 때 꽂혀 있던 것도 한 번 검사하고, 정책이 꺼져 있을 때 꽂힌 것은 검사하지 않음. 이벤트 `usb.scan`.
- `Policy.SmartScreen`, `EdgeSmartScreen` (1/0/null): `SmartScreenPlan.Entries`가 Registry.pol 항목(`Windows\System` `EnableSmartScreen`·`ShellSmartScreenLevel`, `Edge` `SmartScreenEnabled`)을 만들어 로컬 그룹 정책 적용에 합칩니다. 소유 기록·되돌리기·덮어쓰기 감지는 관리 템플릿과 같음. Microsoft Store 앱 SmartScreen은 사용자별(HKCU) 설정이라 다루지 않음.
- 서버 `UiApi.NeedsAgent`: 정책에 1.6.4 기능이 있으면 그보다 낮은 에이전트에 "에이전트 1.6.4 필요".

## 데이터 폴더 권한 (1.6.5)

- `Files.EnsureSecureDir`: 폴더 권한을 SYSTEM·Administrators 전체 제어만(상속 끊음)으로 바꾸고 **소유자도 이 프로세스(SYSTEM/관리자)로** 바꿉니다. 일반 사용자가 설치 전에 `%ProgramData%\PolicyDrop\...`을 먼저 만들어 두면, 소유자 권한으로 나중에 권한을 되돌려 키를 읽거나 업데이트 exe를 바꿔치기할 수 있기 때문입니다.
- 위 폴더 `%ProgramData%\PolicyDrop`도 같이 잠급니다 (그 폴더를 가진 사용자는 안의 폴더 이름을 바꿔 바꿔치기할 수 있음).
- 프로세스마다 처음 잠글 때 안의 파일·폴더를 상속 권한으로 되돌립니다(소유자 변경, 직접 준 권한 삭제). 미리 넣어 둔 파일은 `File.Replace`가 그 권한을 이어받으므로. 정션·심볼릭 링크는 따라가지 않고 링크만 지웁니다. 바꿀 수 없는 항목은 지웁니다.
- 폴더 자체가 링크이거나 잠그지 못하면 예외 (키를 안전하지 않은 곳에 쓰지 않음). 예전에는 실패를 조용히 넘겼습니다.

## 네트워크 보호·ASR 기록 (1.6.7, 1.6.8)

- ASR 이벤트 1121(차단)·1122(감사)를 `asr.block`·`asr.audit`으로 보냅니다. `Kind` = 규칙 GUID(소문자), `Value` = Path(막은 파일), `Detail` = Process Name. 기록의 "ASR 규칙" 종류(정책이 바꾼 `asr.set`도 포함)로 거를 수 있습니다.

- Defender 이벤트 1125(감사)·1126(차단)을 `net.audit`·`net.block`으로 보냅니다. `Value` = Destination(도메인/IP), `Detail` = Process Name, `Kind` = User. 한 번 읽을 때 같은 (종류, 대상, 프로그램)은 하나만 보냅니다.
- 대시보드 기록의 "네트워크 보호" 종류로 거를 수 있습니다. 차단은 노란색.

## 등록 코드를 넣은 설치 파일 (1.7.0)

- 대시보드 "PC 추가"의 **설치 파일 받기**: `GET /api/ui/enroll/installer?code=&server=&image=` (로그인 필요, 감사 `enroll.installer`). 서버 옆 `PolicyDrop.Agent.exe` 뒤에 `[SetupConfig JSON][길이 int32 LE]["PDSETUP1"]`을 붙여 내려줌. 사용 가능한 코드만.
- 에이전트를 인자 없이 실행하면(더블클릭) 붙은 설정을 읽어, 관리자가 아니면 `runas`로 `--setup --pause` 재실행 → `Install(server, code, image)`. 배포 도구는 관리자로 `--setup`.
- 설치할 때는 붙은 설정을 뺀 원래 exe만 Program Files에 복사 → 설치된 exe가 서버 패키지와 같아 자동 업데이트 비교에 영향 없음.
- 파일에 코드가 평문으로 들어 있으므로 받은 사람은 누구나 등록 가능. 대시보드가 승인 필요·횟수 제한을 권함. Authenticode 서명된 exe라면 뒤에 붙이면 서명이 깨짐(현재 서명 안 함).

## 트레이 아이콘·PC 관리자 로그인 (1.8.0)

- 트레이 = 같은 exe `--tray` (사용자 권한, HKLM Run 키 "PolicyDrop Tray"). 권한 없음: 서비스에 명명된 파이프 `PolicyDropAgent`로 요청만 함 (`LocalControl.cs`, 연결당 한 줄 JSON).
  - 파이프 ACL: Authenticated Users 읽기·쓰기(새 인스턴스 만들기 없음), SYSTEM 전체. 트레이는 `GetNamedPipeServerSessionId == 0`(서비스)인지 확인한 뒤에만 보냄 → 서비스가 멈춘 사이 사용자가 만든 가짜 파이프에 비밀번호를 넘기지 않음.
  - 서비스는 `GetNamedPipeClientSessionId`로 요청한 세션을 알고, 기록용 사용자 이름은 `WTSQuerySessionInformation`.
- PC 관리 비밀번호: 서버 `Config.LocalAdminHash` (Crypto.HashPassword, PBKDF2-SHA256 20만 회) → `SyncResponse.LocalAdmin`으로 매 동기화 → `AgentState.LocalAdminHash`. 틀린 횟수는 메모리에만 (`MaintPlan.WaitMs`).
- 로그인(`BeginMaint`): 실시간 보호 상태·제외 목록을 `AgentState.MaintRtp/MaintExcl`에 저장 후 즉시 저장, `MaintUntil` = 30분 뒤. 그동안 `Tick`이 `ApplyPolicy`를 건너뜀. 트레이 명령은 `LocalCommand` (서버 기록용 상태 ServerExcl·TimedExcl을 건드리지 않음).
- 끝(`EndMaint`): 실시간 보호를 저장 값으로, 제외는 `MaintPlan.Restore` 차이대로(글자 그대로) 되돌린 뒤 `policyDue`. 계기: 트레이 잠그기, `OnSessionChange`(로그오프·잠금·연결 끊김), 시간 초과, 트레이 하트비트 1분 없음, 서비스 시작 때 `MaintUntil`이 남아 있음.
- 업데이트: `ServiceTool.UpdateFiles`가 덮어쓰기 대신 기존 exe를 `.old`로 이름 바꿈(실행 중인 트레이가 잡고 있어도 됨). 트레이는 서비스 버전이 자기와 다르면 새 exe로 다시 뜸(뮤텍스 `Local\PolicyDropTray`를 10초 기다림).

### 2단계 (1.9.0)

- 로그인할 때 더 저장: 보호 설정(`ReadPrefValues`) → `MaintPrefs`, ASR(`Defender.GetAsr`, 디펜더가 꺼져 있으면 null) → `MaintAsr`, Registry.pol 전체 → `MaintPol`.
- 트레이 Op `prot`(현재 값 `LocalProt`), 명령 `pref.set`(PUA·CFA·네트워크 보호 0~2, 이동식 드라이브 0/1 — `MaintPlan.ValidPref`), `asr.set`(GUID, ""=지움/0/1/2/6), `ss.set`(win/edge, ""/0/1 → `SmartScreenPlan.WithSmartScreen`으로 Registry.pol 고쳐 씀). gpupdate는 뒤에서(`WritePol`).
- 잠글 때: 보호 설정은 저장 값과 다른 것만, ASR은 `MaintPlan.RestoreAsr`, Registry.pol은 저장한 목록과 다르면 통째로 되돌려 씀.
- 정책 `HideVirusUi` → `SmartScreenPlan.Entries`에 `...\Windows Defender Security Center\Virus and threat protection\UILockdown=1`. 로그인하면 Registry.pol에서 이 항목만 빼고 씀 (잠글 때 저장 목록으로 되돌아가며 다시 숨김). 에이전트 1.9.0 필요.
