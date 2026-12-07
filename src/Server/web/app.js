'use strict';
// PolicyDrop 대시보드. 빌드 도구 없이 쓰는 순수 JS (서버 exe에 포함됨)

// ===== 문구 =====
const L = {
  ko: {
    'tab.pcs': 'PC', 'tab.policies': '정책', 'tab.events': '기록', 'tab.enroll': 'PC 추가', 'tab.settings': '설정',
    'logout': '로그아웃',
    'login.title': '대시보드 로그인', 'login.pw': '비밀번호', 'login.go': '로그인',
    'setup.title': '대시보드 비밀번호 정하기', 'setup.desc': '처음 실행입니다. 이 대시보드에 쓸 비밀번호를 정하세요 (8자 이상).',
    'setup.pw2': '비밀번호 확인', 'setup.go': '정하고 시작', 'setup.mismatch': '두 비밀번호가 다릅니다.',
    'setup.remote': '처음 비밀번호는 서버 PC에서만 정할 수 있습니다. 서버 PC에서 http://localhost:{0}/ 을 여세요.',
    'err.login': '로그인이 필요합니다.', 'err.login.wrong': '비밀번호가 틀렸습니다.', 'err.login.locked': '여러 번 틀려 5분 동안 잠겼습니다.',
    'err.pw.short': '비밀번호는 8자 이상이어야 합니다.', 'err.pw.long': '비밀번호가 너무 깁니다.',
    'err.csrf': '세션이 바뀌었습니다. 새로 고침하세요.', 'err.network': '서버에 연결할 수 없습니다. 서버 PC에서 PolicyDrop 서비스가 실행 중인지 확인하고 다시 시도하세요.',
    'err.cmd.value': '값이 비었거나 올바르지 않습니다.', 'err.cmd.path': '검사할 경로를 입력하세요.', 'err.pol.name': '정책 이름을 입력하세요.',
    'err.name': '이름을 확인하세요 (1~64자).', 'err.generic': '처리하지 못했습니다 ({0}). 페이지를 새로 고친 뒤 다시 시도하세요.',

    'pcs.title': 'PC', 'pcs.count': '{0}대 · 온라인 {1}대', 'pcs.empty': '아직 등록된 PC가 없습니다. "PC 추가" 탭에서 에이전트를 설치하세요.',
    'pcs.sel': '{0}대 선택', 'pcs.selnone': 'PC를 골라 한꺼번에 실행할 수 있습니다',
    'pcs.pol.all': '전체', 'pcs.pol.empty': '이 정책을 쓰는 PC가 없습니다.', 'pcs.pol.edit': '이 정책 편집', 'pcs.pol.strict': '제외 자동 제거 중',
    'col.name': '이름', 'col.conn': '연결', 'col.rtp': '실시간 보호', 'col.sig': '보호 업데이트', 'col.scan': '마지막 검사', 'col.policy': '정책', 'col.work': '진행',
    'act.on': '실시간 보호 켜기', 'act.off': '실시간 보호 끄기…', 'act.quick': '빠른 검사', 'act.full': '전체 검사', 'act.sig': '보호 업데이트',
    'act.assign': '정책 지정…', 'act.assign.none': '(정책 없음)', 'act.refresh': '상태 새로 고침', 'act.custom': '이 경로 검사',
    'dur.30': '30분', 'dur.60': '1시간', 'dur.120': '2시간', 'dur.240': '4시간', 'dur.0': '직접 켤 때까지',
    'confirm.off': '{0}대의 실시간 보호를 끕니다 ({1}).\n기간이 지나면 에이전트가 스스로 다시 켭니다.\n\n계속할까요?',
    'confirm.off.0': '{0}대의 실시간 보호를 끕니다 (직접 켤 때까지).\n대시보드에서 켤 때까지 꺼져 있습니다.\n\n계속할까요?',
    'confirm.full': '{0}대에서 전체 검사를 시작합니다. 몇 시간 걸릴 수 있고 PC가 느려질 수 있습니다. 계속할까요?',
    'confirm.assign': '{0}대에 정책 "{1}"을(를) 지정합니다. 계속할까요?',
    'confirm.unassign': '{0}대의 정책을 해제합니다 (그룹 정책도 받지 않음). 정책으로 넣은 제외는 각 PC에서 지워집니다. 계속할까요?',
    'confirm.inherit': '{0}대가 그룹 정책을 따르게 합니다. 계속할까요?', 'act.assign.inherit': '(그룹 정책 따르기)',
    'sent': '명령을 보냈습니다 ({0}대).', 'saved': '저장했습니다.',

    'online': '온라인', 'offline': '오프라인', 'seen': '{0} 전',
    'rtp.on': '켜짐', 'rtp.off': '꺼짐', 'rtp.unknown': '알 수 없음', 'rtp.until': '{0}에 다시 켜짐', 'rtp.indef': '직접 켤 때까지',
    'tamper': '변조 방지', 'tamper.on': '변조 방지 켜짐 — 끌 수 없음', 'def.off': '디펜더 꺼짐 — 다른 백신 사용', 'def.other': '사용 중: {0}', 'def.mode': '디펜더 모드: {0}',
    'pol.defoff': '디펜더 꺼짐 — ASR 미적용', 'pol.defoff.help': '다른 백신을 쓰는 동안 디펜더는 ASR 규칙을 실행하지 않아 적용하지 않습니다. 다른 백신을 지우면 자동으로 적용합니다.',
    'is.def.off.asr': 'ASR: 디펜더가 꺼져 있어 적용하지 않음 (다른 백신: {0}). 다른 백신을 지우면 자동으로 적용합니다.', 'rtp.locked': '조직 정책: {0}로 고정',
    'sig.age': '{0}일 지남', 'sig.today': '오늘', 'never': '없음',
    'scan.quick': '빠른 검사', 'scan.full': '전체 검사', 'scan.custom': '사용자 지정 검사', 'scan.other': '검사',
    'pol.none': '없음', 'pol.ok': '적용됨', 'pol.issue': '문제 {0}건', 'pol.sync': '전달 중', 'pol.wait': '적용 대기',
    'busy.scan:quick': '빠른 검사 중', 'busy.scan:full': '전체 검사 중', 'busy.scan:custom': '검사 중', 'busy.sigupdate': '업데이트 중',
    'pending': '명령 {0}건 대기',

    'd.close': '닫기', 'd.rename': '이름 바꾸기', 'd.rename.prompt': '새 이름', 'd.status': '상태', 'd.actions': '동작',
    'd.os': 'Windows', 'd.user': '로그온 사용자', 'd.ip': 'IP 주소', 'd.agent': '에이전트', 'd.enrolled': '등록', 'd.lastseen': '마지막 접속',
    'd.rtp': '실시간 보호', 'd.sig': '보호 업데이트', 'd.engine': '엔진 / 플랫폼', 'd.quick': '마지막 빠른 검사', 'd.full': '마지막 전체 검사',
    'd.policy': '정책', 'd.policy.applied': '{0} 적용', 'd.busy': '진행 중', 'd.custom.ph': '예: D:\\Backup',
    'd.excl': '검사 제외', 'd.excl.paths': '폴더·파일', 'd.excl.procs': '프로세스', 'd.excl.exts': '확장자', 'd.excl.none': '없음',
    'd.excl.hidden': '조직 정책이 제외 목록을 숨겨 볼 수 없습니다.', 'd.excl.ignored': '조직 정책이 로컬 제외를 무시하도록 설정되어 있어, 추가해도 적용되지 않습니다.',
    'd.excl.add': '추가', 'd.excl.value.ph': '경로, 프로세스 이름 또는 확장자', 'd.excl.rt': '실시간 보호에서만 제외 (권장)',
    'd.excl.rt.help': '복사·열기 때만 건너뛰고 수동·예약 검사는 합니다. Defender 플랫폼 4.18.2205.7 이상.',
    'd.excl.remove': '제거', 'd.excl.confirm': '이 제외를 제거할까요?\n{0}',
    'scope.rt': '실시간만', 'scope.all': '모든 검사', 'scope.cond': '조건부',
    'd.cmds': '명령 기록', 'd.events': '최근 기록', 'd.danger': 'PC 제거',
    'd.unenroll': '에이전트 해제 후 제거', 'd.unenroll.help': '에이전트가 끈 실시간 보호를 켜고 정책으로 넣은 제외를 지운 뒤, 서비스를 스스로 지웁니다. PC가 온라인이어야 합니다.',
    'd.unenroll.confirm': '"{0}"의 에이전트를 해제하고 목록에서 제거할까요?',
    'd.forget': '목록에서만 삭제', 'd.forget.help': 'PC에 연결할 수 없을 때. 에이전트는 남아 있고 서버가 거부합니다. PC에서 PolicyDrop.Agent.exe --uninstall 로 지우세요.',
    'd.forget.confirm': '"{0}"을(를) 목록에서 삭제할까요? 에이전트는 PC에 남습니다.',
    'col.time': '시각', 'col.cmd': '명령', 'col.state': '상태', 'col.result': '결과', 'col.pc': 'PC', 'col.event': '내용', 'col.by': '주체',
    'st.pending': '대기', 'st.sent': '전달함', 'st.running': '실행 중', 'st.done': '완료', 'st.failed': '실패', 'st.expired': '만료', 'st.expired.help': 'PC가 15분 안에 명령을 받지 못했거나, 12시간이 지나도 결과가 오지 않았습니다.',

    'cmd.refresh': '상태 새로 고침', 'cmd.rtp.on': '실시간 보호 켜기', 'cmd.rtp.off': '실시간 보호 끄기 ({0})', 'cmd.excl.add': '제외 추가: {0}', 'cmd.excl.remove': '제외 제거: {0}',
    'cmd.scan': '{0}', 'cmd.sigupdate': '보호 업데이트', 'cmd.unenroll': '에이전트 해제',

    'by.local': 'PC 관리자', 'evt.local': 'PC 관리자 로그인',
    'ev.local.unlock': '{0}이(가) PC 관리자로 로그인 ({1}분)', 'ev.local.lock': 'PC 관리자 로그인 끝 ({0}) — 바꾼 설정을 되돌림', 'ev.local.fail': '{0}의 PC 관리 비밀번호가 틀림 ({1}번째)',
    'lk.user': '잠그기', 'lk.logoff': '로그오프', 'lk.screenlock': '화면 잠금', 'lk.disconnect': '연결 끊김', 'lk.timeout': '시간 지남', 'lk.tray': '트레이 종료', 'lk.restart': '서비스 다시 시작',
    'set.la': 'PC 관리 비밀번호', 'set.la.help': '각 PC의 트레이 아이콘에서 이 비밀번호로 로그인하면 {0}분 동안 그 PC의 실시간 보호·제외를 바꾸고 검사할 수 있습니다. 로그오프·화면 잠금·시간이 지나면 바꾼 설정은 원래대로 돌아가고 정책을 다시 따릅니다. 정하지 않으면 트레이에서 로그인할 수 없습니다.',
    'set.la.on': '설정됨', 'set.la.off': '정하지 않음', 'set.la.new': '새 PC 관리 비밀번호 (8자 이상)', 'set.la.save': '저장', 'set.la.clear': '지우기',
    'set.la.saved': 'PC 관리 비밀번호를 저장했습니다. 각 PC가 다음 연결 때 받습니다.', 'set.la.cleared': 'PC 관리 비밀번호를 지웠습니다.',
    'set.la.warn': '비밀번호 해시가 모든 PC에 저장됩니다. 대시보드 비밀번호와 다른 값을 쓰세요.', 'err.localadmin.short': '8자 이상으로 정하세요.',
    'audit.localadmin.set': 'PC 관리 비밀번호 정함', 'audit.localadmin.clear': 'PC 관리 비밀번호 지움',
    'set.bk': '백업', 'set.bk.dir': '백업할 폴더 (서버 PC)', 'set.bk.go': '지금 백업', 'set.bk.done': '백업했습니다: {0}',
    'set.bk.help': '설정, PC 목록, 정책, 그룹, 기록과 서버 키를 이 폴더 안의 날짜 이름 폴더로 복사합니다. 서버 PC가 망가질 때를 대비해 다른 디스크에 두세요. 되돌리기와 매일 자동 백업은 README의 "서버 백업·복원"을 보세요.',
    'set.bk.warn': '백업에는 서버 키가 들어 있어 관리자만 열 수 있게 잠급니다. 잠글 수 없는 곳(FAT32·exFAT USB, 네트워크 폴더)에는 저장하지 않습니다.',
    'set.bk.remote': '백업에는 서버 키가 들어 있어 서버 PC에서 대시보드를 열었을 때만 할 수 있습니다.',
    'err.backup.local': '서버 PC에서 연 대시보드에서만 백업할 수 있습니다.', 'err.backup.path': 'D:\\Backup 처럼 서버 PC의 드라이브 경로를 넣으세요.', 'err.backup.failed': '백업하지 못했습니다.',
    'audit.backup': '서버 데이터 백업',
    'by.server': '대시보드', 'by.policy': '정책', 'by.timer': '예약 시각', 'by.external': '외부', 'by.gpo': '그룹 정책', 'by.agent': '에이전트',
    'ev.agent.start': '에이전트 시작 ({0})', 'ev.agent.enrolled': '서버에 등록됨', 'ev.agent.error': '오류: {0}',
    'ev.rtp.on': '실시간 보호 켜짐', 'ev.rtp.off': '실시간 보호 꺼짐', 'ev.rtp.off.min': '실시간 보호 꺼짐 ({0})',
    'ev.excl.add': '{0} 제외 추가: {1}', 'ev.excl.remove': '{0} 제외 삭제: {1}',
    'ev.threat': '위협 발견: {0}', 'ev.threat.action': '위협 조치 ({1}): {0}',
    'ev.scan.done': '{0} 완료', 'ev.scan.fail': '{0} 실패: {1}',
    'ev.sig.done': '보호 업데이트: {0}', 'ev.sig.same': '보호 업데이트: 이미 최신 ({0})', 'ev.sig.fail': '보호 업데이트 실패: {0}',
    'ev.policy.applied': '정책 적용됨: {0} ({1})', 'ev.policy.issue': '정책 문제: {0}', 'ev.schedule.set': '예약 검사 설정: {0}',
    'kind.Paths': '폴더·파일', 'kind.Processes': '프로세스', 'kind.Extensions': '확장자',

    'e.E_TAMPER': '변조 방지가 켜져 있어 바꿀 수 없습니다. 그 PC의 Windows 보안에서 변조 방지를 먼저 끄세요.',
    'e.E_POLICY': '조직 정책({0})으로 고정되어 있어 바꿀 수 없습니다.',
    'e.E_NOCHANGE': '명령은 실행했지만 상태가 바뀌지 않았습니다 (변조 방지·조직 정책 확인).',
    'e.E_BUSY': '다른 작업이 진행 중입니다 ({0}).', 'e.E_KIND': '제외 종류가 올바르지 않습니다.', 'e.E_VALUE': '값이 올바르지 않습니다.', 'e.E_UNKNOWN': '이 에이전트가 모르는 명령입니다 ({0}).',
    'i.W_IGNORED': '추가했지만 조직 정책 때문에 적용되지 않습니다.', 'i.W_POLICY': '정책에 있는 항목이라 다음 정책 적용 때 다시 추가됩니다.',
    'i.already-off': '이미 꺼져 있어 다시 켜질 시각만 바꿨습니다.', 'i.uptodate': '이미 최신입니다.',

    'is.excl.fail': '{0} 제외 "{1}" 적용 실패: {2}', 'is.excl.ignored': '조직 정책이 로컬 제외를 무시합니다 (적용 안 됨).',
    'is.rtp.locked': '실시간 보호가 조직 정책({0})으로 꺼져 있습니다.', 'is.rtp.loop': '실시간 보호를 10분에 3번 넘게 다시 켜야 해서 멈췄습니다 (다른 프로그램이 끄는 중?).',
    'is.rtp.fail': '실시간 보호를 켜지 못했습니다: {0}', 'is.locked': '{0}: 조직 정책({1})으로 고정',
    'is.schedule.fail': '예약 검사 설정 실패: {0}', 'is.sig.stale': '보호 업데이트가 {0}일 지났습니다.',
    'pref.ScanScheduleDay': '예약 검사 요일', 'pref.ScanScheduleTime': '예약 검사 시각', 'pref.ScanParameters': '예약 검사 종류',

    'pol.title': '정책', 'pol.new': '새 정책', 'pol.empty': '정책이 없습니다. "새 정책"으로 만드세요.',
    'pol.help': '정책은 PC들이 지킬 Defender 설정입니다. 에이전트는 받은 정책을 기억해, 서버에 연결되지 않아도 계속 지킵니다.',
    'pol.name': '이름', 'pol.rtp': '실시간 보호를 항상 켜 둠', 'pol.rtp.help': '꺼져 있으면 에이전트가 다시 켭니다. 대시보드에서 기간을 정해 끈 동안은 예외입니다.',
    'pol.excl': '검사 제외', 'pol.excl.help': '정책으로 넣은 제외만 관리합니다. 정책에서 빼면 PC에서도 지우고, 원래 PC에 있던 제외는 건드리지 않습니다.',
    'pol.excl.add': '제외 추가', 'pol.excl.none': '없음',
    'pol.sched': '예약 검사 관리', 'pol.sched.day': '요일', 'pol.sched.time': '시각', 'pol.sched.type': '종류',
    'pol.sched.help': 'Windows 자동 유지 관리와 함께 실행되어 정한 시각보다 늦어질 수 있습니다.',
    'pol.sig': '보호 업데이트가 오래되면 업데이트', 'pol.sig.off': '관리 안 함', 'pol.sig.days': '{0}일 넘으면',
    'pol.save': '저장', 'pol.delete': '삭제', 'pol.delete.confirm': '정책 "{0}"을(를) 삭제할까요? 이 정책을 쓰던 PC에서는 정책으로 넣은 제외가 지워집니다.',
    'pol.version': '버전 {0} · {1} 수정', 'pol.unsaved': '저장하지 않은 변경', 'pol.discard': '저장하지 않은 정책 변경을 버릴까요?',
    'day.0': '매일', 'day.1': '일요일', 'day.2': '월요일', 'day.3': '화요일', 'day.4': '수요일', 'day.5': '목요일', 'day.6': '금요일', 'day.7': '토요일', 'day.8': '안 함',
    'stype.1': '빠른 검사', 'stype.2': '전체 검사',

    'ev.title': '기록', 'ev.filter.pc': '모든 PC', 'ev.filter.type': '모든 종류', 'ev.search': '검색', 'ev.empty': '기록이 없습니다.',
    'ev.day': '끝 날짜', 'ev.span': '기간', 'ev.span.1': '그날 하루', 'ev.span.7': '7일', 'ev.span.30': '30일', 'ev.span.all': '보관 기간 전체',
    'ev.more': '최근 {0}건만 표시했습니다. PC·종류·검색어나 기간으로 좁히세요.', 'ev.keep': '기록 보관 {0}일 · 가장 오래된 기록 {1}', 'ev.auto': '오늘 하루를 볼 때만 자동으로 새로 고칩니다.',
    'd.events.all': '전체 기록 보기',
    'set.keep': '기록 보관 일수', 'set.keep.help': 'PC 기록은 날짜별 파일에 저장하고, 보관 일수가 지난 날의 파일을 지웁니다. 지금 기록 {0}.',
    'set.keep.cut': '보관 일수를 {0}일로 줄이면 그보다 오래된 기록이 바로 지워집니다. 계속할까요?', 'err.set.keep': '기록 보관 일수는 1~3650일로 정하세요.',
    'set.cap': '기록 최대 용량 (GB, 0 = 제한 없음)', 'set.cap.help': '넘으면 보관 일수가 남았어도 가장 오래된 날부터 지우고 관리 기록에 남깁니다. 기록이 폭주해 디스크가 가득 차는 것을 막습니다.',
    'set.cap.cut': '최대 용량을 {0} GB로 줄이면 넘는 만큼 오래된 기록이 바로 지워집니다. 계속할까요?', 'err.set.cap': '기록 최대 용량은 0~100000 GB로 정하세요.', 'audit.events.cap': '용량 상한으로 기록 삭제',
    'evt.threat': '위협', 'evt.rtp': '실시간 보호', 'evt.excl': '검사 제외', 'evt.scan': '검사', 'evt.sig': '보호 업데이트', 'evt.policy': '정책', 'evt.agent': '에이전트', 'evt.net': '네트워크 보호', 'evt.asr': 'ASR 규칙',
    'ev.asr.block': 'ASR "{0}"이(가) 막음: {1}', 'ev.asr.audit': 'ASR "{0}"(감사): {1} — 차단 모드였다면 막았음',
    'ev.net.block': '네트워크 보호가 {0} 연결을 차단함', 'ev.net.audit': '네트워크 보호(감사): {0} 연결 — 차단 모드였다면 막았음', 'ev.net.proc': '프로그램: {0}',

    'en.title': 'PC 추가', 'en.step1': '1. 등록 코드 만들기', 'en.step2': '2. PC에 에이전트 설치', 'en.codes': '등록 코드',
    'en.hours': '유효 기간', 'en.h1': '1시간', 'en.h24': '24시간', 'en.h168': '7일', 'en.uses': '사용 횟수', 'en.uses.0': '제한 없음', 'en.uses.1': '1대', 'en.uses.10': '10대',
    'en.note': '메모 (선택)', 'en.create': '코드 만들기', 'en.none': '등록 코드가 없습니다. 위에서 만드세요.',
    'en.code': '코드', 'en.expires': '만료', 'en.used': '사용', 'en.revoke': '폐기', 'en.revoke.confirm': '이 코드를 폐기할까요? 이미 등록된 PC는 그대로입니다.',
    'en.active': '사용 가능', 'en.inactive': '만료됨',
    'en.dl': '에이전트 받기', 'en.dl.none': '서버 exe 옆에 PolicyDrop.Agent.exe가 없어 내려받기를 제공하지 않습니다. 직접 복사하세요.',
    'en.sha': 'SHA-256',
    'en.inst': '관리할 PC에서 관리자 명령 프롬프트를 열고 실행합니다:', 'en.inst.auto': '같은 서브넷이면 서버 주소 없이 LAN에서 찾게 할 수도 있습니다:',
    'en.inst.nocode': '먼저 등록 코드를 만드세요.', 'en.copy': '복사', 'en.copied': '복사했습니다.',
    'en.what': '에이전트는 "PolicyDrop Agent" 서비스(LocalSystem)로 설치되어 서버에 먼저 연결합니다. 방화벽은 서버 쪽만 열면 됩니다 (TCP {0}, UDP {1}, 같은 서브넷만).',
    'en.notes': '설치하면 에이전트가 끈 실시간 보호·정책 제외는 "PolicyDrop.Agent.exe --uninstall" 또는 대시보드의 "에이전트 해제"로 되돌립니다.',

    'set.title': '설정', 'set.server': '서버', 'set.host': '컴퓨터 이름', 'set.addr': 'LAN 주소', 'set.port': 'HTTP 포트', 'set.udp': 'LAN 검색 (UDP)',
    'set.data': '데이터 폴더', 'set.version': '버전', 'set.access': '접속',
    'set.remote': 'LAN의 다른 PC에서 대시보드 열기 허용', 'set.remote.warn': '대시보드는 암호화되지 않은 HTTP입니다. 같은 네트워크의 다른 사람이 비밀번호와 화면 내용을 엿볼 수 있습니다. 믿을 수 있는 네트워크에서만 켜세요.',
    'set.disc': 'LAN 검색에 응답 (에이전트가 서버 주소 없이 찾을 수 있음)', 'set.save': '저장',
    'set.pw': '비밀번호 바꾸기', 'set.pw.old': '현재 비밀번호', 'set.pw.new': '새 비밀번호', 'set.pw.go': '바꾸기', 'set.pw.done': '비밀번호를 바꿨습니다. 다른 곳의 로그인은 끊었습니다.',
    'set.pw.reset': '비밀번호를 잊었으면 서버 PC에서 "PolicyDrop.Server.exe --reset-password" 를 실행하세요.',
    'set.audit': '관리 기록', 'set.audit.ip': 'IP', 'set.audit.action': '동작', 'set.audit.detail': '내용',

    // 위협·오프라인 검사·시간 제한 제외
    'act.clean': '활성 위협 제거', 'act.offline': '오프라인 검사',
    'confirm.clean': '{0}대에서 활성 위협을 모두 치료·제거합니다. 계속할까요?',
    'confirm.offline': '"{0}"에서 Microsoft Defender 오프라인 검사를 시작합니다.\n\nPC가 곧 다시 시작되고 약 15분 동안 쓸 수 없습니다. 저장하지 않은 작업은 잃습니다.\n\n계속할까요?',
    'cmd.threat.clean': '활성 위협 제거', 'cmd.threat.restore': '격리 복원: {0}', 'cmd.scan.offline': '오프라인 검사', 'cmd.excl.timed': '{0} · {1} 뒤 제거',
    'busy.threat.clean': '위협 제거 중', 'scan.offline': '오프라인 검사',
    'i.W_EXISTS': '이미 있던 제외라 시간 제한을 걸지 않았습니다 (그대로 둡니다).', 'i.W_REBOOT': 'PC가 곧 다시 시작되어 오프라인 검사를 합니다.',
    'i.W_RESTORED': '복원했습니다. 제외하지 않으면 다시 발견될 수 있습니다.', 'i.T_NONE': '활성 위협이 없습니다.', 'i.T_CLEAN': '활성 위협 {0}건 → {1}건',
    'd.excl.dur': '기간', 'dur.keep': '계속 둠', 'dur.480': '8시간', 'dur.1440': '1일', 'd.excl.until': '{0}에 제거',
    'd.excl.dur.help': '기간을 정하면 그 시각에 에이전트가 스스로 지웁니다. 변조 방지 때문에 실시간 보호를 끌 수 없을 때 대신 쓰세요.',
    'd.threats': '위협', 'd.threats.none': '기록된 위협이 없습니다.', 'd.threats.active': '활성 위협 {0}건', 'col.threat': '위협', 'col.sev': '심각도', 'col.tstatus': '상태', 'col.file': '파일',
    'd.restore': '복원', 'd.restore.confirm': '격리된 "{0}"을(를) 복원할까요?\n{1}\n\n악성 파일일 수 있습니다. 복원한 파일은 다시 발견될 수 있으니, 필요하면 제외도 추가하세요.',
    'sev.0': '알 수 없음', 'sev.1': '낮음', 'sev.2': '보통', 'sev.3': '보통', 'sev.4': '높음', 'sev.5': '심각',
    'tst.0': '알 수 없음', 'tst.1': '발견', 'tst.2': '치료됨', 'tst.3': '격리됨', 'tst.4': '제거됨', 'tst.5': '허용됨', 'tst.6': '차단됨',
    'tst.other': '상태 코드 {0}', 'tst.102': '격리 실패', 'tst.103': '제거 실패', 'tst.104': '허용 실패', 'tst.105': '중단됨', 'tst.107': '차단 실패',

    // 보호 설정
    'd.prot': '보호 설정', 'prot.pua': 'PUA(원치 않는 앱) 차단', 'prot.cfa': '랜섬웨어 보호', 'prot.apps': '랜섬웨어 보호 허용 앱', 'prot.net': '네트워크 보호',
    'prot.cpu': '검사 CPU 한도', 'prot.rem': '이동식 드라이브 검사', 'prot.asr': 'ASR 규칙', 'prot.on': '켜짐', 'prot.off': '꺼짐', 'prot.none': '없음',
    'mode.0': '끔', 'mode.1': '차단', 'mode.2': '감사', 'mode.3': '디스크 수정만 차단', 'mode.4': '디스크 수정만 감사', 'mode.6': '경고',
    'pref.PUAProtection': 'PUA 차단', 'pref.EnableControlledFolderAccess': '랜섬웨어 보호', 'pref.EnableNetworkProtection': '네트워크 보호',
    'pref.ScanAvgCPULoadFactor': '검사 CPU 한도', 'pref.DisableRemovableDriveScanning': '이동식 드라이브 검사',
    'is.pref.nochange': '{0}: 적용했지만 값이 바뀌지 않았습니다 (조직 정책·변조 방지 확인).', 'is.pref.fail': '{0} 설정 실패: {1}',
    'is.asr.locked': 'ASR "{0}": 조직 정책({1})으로 고정', 'is.asr.fail': 'ASR "{0}" 설정 실패: {1}', 'is.asr.nochange': 'ASR "{0}": 적용했지만 바뀌지 않았습니다.',
    'is.cfa.fail': '허용 앱 "{0}" 적용 실패: {1}',
    'ev.pref.set': '{0}: {1}', 'ev.restore': '원래대로', 'ev.asr.set': 'ASR {0}: {1}', 'ev.asr.removed': '설정 안 함',
    'ev.cfa.app.add': '랜섬웨어 보호 허용 앱 추가: {0}', 'ev.cfa.app.remove': '랜섬웨어 보호 허용 앱 삭제: {0}',
    'ev.threat.clean': '활성 위협 제거: {0}건 → {1}건', 'ev.threat.clean.fail': '활성 위협 제거 실패: {0}', 'ev.threat.restore': '격리 복원: {0}', 'ev.scan.offline': '오프라인 검사 시작 (PC 다시 시작)',
    'ev.excl.timed': '{0} 뒤 제거',
    'pol.prot': '보호 설정', 'pol.prot.help': '"관리 안 함"이면 PC의 설정을 건드리지 않습니다. 정책이 바꾼 설정은 원래 값을 기억했다가, 정책에서 빼거나 정책을 해제하면 되돌립니다. 변조 방지가 보호하지 않는 설정이라 변조 방지가 켜져 있어도 바꿀 수 있습니다.',
    'pol.unmanaged': '관리 안 함',
    'pol.pua.help': '광고·번들웨어 같은 원치 않는 앱을 막습니다.',
    'pol.cfa.help': '문서·사진 같은 보호 폴더를 허용되지 않은 앱이 바꾸지 못하게 합니다. 처음에는 감사로 써 보고, 막히는 앱을 허용 앱에 넣은 뒤 차단으로 바꾸세요.',
    'pol.apps.add': '허용 앱 추가', 'pol.apps.ph': '예: C:\\Program Files\\App\\app.exe', 'pol.apps.none': '없음',
    'pol.net.help': '위험한 도메인·IP로의 연결을 막습니다.',
    'pol.cpu.help': '검사가 쓰는 평균 CPU 비율입니다. Defender 기본값은 50%입니다.',
    'pol.rem.help': '전체 검사 때 USB 같은 이동식 드라이브도 검사합니다.',
    'prot.usb': 'USB 꽂으면 검사', 'pol.usb.help': 'USB 메모리, SD 카드, USB 외장 하드·SSD를 연결하면 바로 그 드라이브를 검사합니다. 결과는 기록과 위협 목록에 나옵니다. 큰 외장 하드는 검사가 오래 걸릴 수 있습니다.',
    'prot.ss': 'SmartScreen (앱 및 파일 확인)', 'pol.ss.help': '인터넷에서 받은 앱·파일을 실행할 때 확인합니다. 로컬 그룹 정책으로 고정하므로 사용자가 Windows 보안에서 바꿀 수 없습니다.',
    'prot.edge': 'SmartScreen (Microsoft Edge)', 'pol.edge.help': 'Edge의 피싱·악성 사이트 차단입니다. Edge를 다시 시작하면 반영됩니다.',
    'prot.hideui': 'Windows 보안의 바이러스 및 위협 방지 화면 숨기기', 'pol.hideui.help': '사용자가 Windows 보안 앱에서 Defender 설정 화면을 열 수 없게 합니다 (로컬 그룹 정책). 트레이에서 PC 관리자로 로그인한 동안에는 보이고, 잠그면 다시 숨겨집니다. 로컬 관리자의 PowerShell 변경은 막지 못합니다.',
    'ev.ss.set': 'SmartScreen ({0}) → {1}', 'ss.win': 'Windows', 'ss.edge': 'Edge', 'ss.none': '정책 없음',
    'err.pol.ss': 'SmartScreen 값이 올바르지 않습니다.', 'by.usb': 'USB 연결', 'ev.usb.scan': 'USB {0} 연결 — 검사 시작',
    'pol.asr': 'ASR 규칙 (공격 표면 감소)', 'pol.asr.help': '정책에서 정한 규칙만 관리합니다. 처음에는 감사로 켜서 기록을 확인한 뒤 차단으로 바꾸세요. 실시간 보호가 켜져 있어야 동작하고, 일부 규칙은 Windows 버전·라이선스에 따라 동작하지 않을 수 있습니다.',
    'pol.asr.custom': '다른 규칙 (GUID)', 'pol.asr.add': 'GUID로 규칙 추가',
    'err.pol.asr': 'ASR 규칙 GUID나 동작이 올바르지 않습니다.', 'err.pol.app': '허용 앱 경로가 올바르지 않습니다.', 'err.pol.cpu': 'CPU 한도는 5~100%입니다.', 'err.cmd.minutes': '기간이 올바르지 않습니다.',

    // 정책 밖 제외 자동 제거·의심 제외·감염 흔적
    'pol.strict': '정책·대시보드로 넣지 않은 제외는 바로 지움 (공용 PC 권장)',
    'pol.strict.help': '바이러스가 스스로 넣는 제외(예: C:\\Windows \\System32)를 몇 초 안에 지웁니다. 켜면 PC에 원래 있던 다른 제외도 지워지니, 남길 제외는 먼저 위 목록에 넣으세요. 조직 정책(그룹 정책·Intune)이 넣은 제외와 대시보드에서 넣은 제외는 그대로 둡니다.',
    'pol.strict.state': '정책 밖 제외 자동 제거:', 'pol.preset': '권장 설정 (USB 바이러스 대비)', 'pol.preset.audit': '감사로 넣기', 'pol.preset.block': '차단으로 넣기',
    'pol.preset.help': '정책 밖 제외 자동 제거와 USB 꽂으면 검사를 켜고, ASR 규칙 "USB에서 실행되는 신뢰할 수 없는·서명 없는 프로세스 차단"과 "복사되거나 위장한 시스템 도구 사용 차단"을 넣습니다. 처음에는 감사로 넣어 정상 프로그램이 걸리지 않는지 기록을 확인한 뒤 차단으로 바꾸세요.',
    'pol.preset.state': '이 정책의 현재 값 (저장 전 편집 내용 포함)', 'pol.preset.sum': '권장 {0}개 중 {1}개 켜짐', 'pol.preset.sum.audit': ' (그중 {0}개는 감사 — 기록만 함)',
    'pre.ok': '✓', 'pre.part': '△', 'pre.no': '✗', 'pre.on': '켜짐', 'pre.off': '꺼짐',
    'pol.preset.done': '권장 설정을 넣었습니다. 저장해야 적용됩니다.',
    'ev.excl.guard': '정책 밖 {0} 제외를 지움: {1}',
    'risk.space': '이름 끝 공백 (가짜 시스템 폴더)', 'risk.root': '드라이브 전체', 'risk.usb': '이동식 드라이브', 'risk.system': 'Windows 폴더',
    'risk.lolbin': '시스템 도구', 'risk.ext': '실행 파일 확장자', 'risk.wild': '와일드카드',
    'risk.badge': '의심 제외 {0}건', 'ioc.badge': '감염 흔적', 'd.ioc': '감염 흔적', 'ioc.mockdir': '가짜 시스템 폴더: {0}',
    'd.ioc.help': 'PolicyDrop은 파일을 지우지 않습니다. 그 PC의 관리자 명령 프롬프트에서 아래 명령으로 지운 뒤 전체 검사하세요. 그 폴더를 가리키는 제외가 있으면 먼저 지우세요.',
    'is.guard.hidden': '조직 정책이 제외 목록을 숨겨 정책 밖 제외를 확인할 수 없습니다.', 'is.guard.fail': '정책 밖 {0} 제외 "{1}"을(를) 지우지 못했습니다: {2}',
    // 그룹
    'grp.title': '그룹', 'grp.new': '새 그룹', 'grp.none': '미분류', 'grp.move': '그룹으로 옮기기…', 'grp.empty': '이 그룹에 PC가 없습니다.',
    'grp.help': '그룹을 고르면 그 아래 PC만 보이고, 그룹의 이름·위치·정책을 바꿀 수 있습니다. 그룹 정책은 하위 그룹과 PC가 물려받습니다.',
    'grp.name': '이름', 'grp.parent': '위 그룹', 'grp.top': '(맨 위)', 'grp.pol.inherit': '위 그룹 정책 따르기',
    'grp.inherit.from': '물려받는 정책: {0} ({1}).', 'grp.inherit.none': '위 그룹에서 물려받는 정책이 없습니다.',
    'grp.pol.help': 'PC에 직접 지정한 정책이 그룹 정책보다 우선합니다.', 'grp.child': '하위 그룹 추가',
    'grp.child.prompt': '"{0}" 아래에 만들 그룹 이름', 'grp.new.prompt': '새 그룹 이름',
    'grp.delete.confirm': '그룹 "{0}"을(를) 지울까요?\n그 안의 하위 그룹과 PC는 위 그룹으로 옮겨집니다.',
    'grp.move.confirm': '{0}대를 "{1}"(으)로 옮길까요?\n그룹 정책을 따르는 PC는 정책이 바뀔 수 있습니다.',
    'd.group': '그룹', 'pol.src.pc': '직접 지정', 'pol.src.group': '그룹: {0}',
    'pol.groups': '이 정책을 쓰는 그룹: {0}',
    'err.grp.name': '그룹 이름을 입력하세요 (60자까지, / 없이).', 'err.grp.dup': '같은 위치에 같은 이름의 그룹이 있습니다.', 'err.grp.cycle': '그룹을 자기 아래로 옮길 수 없습니다.',
    'err.grp.depth': '그룹은 8단계까지 만들 수 있습니다.', 'err.grp.parent': '위 그룹을 찾을 수 없습니다.', 'err.group': '그룹을 찾을 수 없습니다.', 'err.policy': '정책을 찾을 수 없습니다.',
    // 서버 주소 알리기·자동 업데이트
    'set.addrs': '서버 주소 알리기', 'set.addrs.help': '에이전트는 여기 나온 주소들을 기억해 두었다가, 서버에 연결되지 않으면 차례로 시도합니다. 응답은 PC별 키로 서명되므로 다른 서버로 옮겨 가지 않습니다.',
    'set.agentip': '에이전트와 통신할 서버 IP', 'set.agentip.all': '모든 IP', 'set.agentip.gone': '{0} (지금 이 PC에 없음)',
    'set.agentip.help': '고르면 이 IP만 씁니다: 에이전트 연결, LAN 찾기 응답, 에이전트에 알리는 주소, 설치 파일. 다른 IP로 들어온 에이전트 연결은 거절되고, 에이전트는 알고 있는 다음 주소(이 IP)로 옮겨 갑니다. 대시보드는 그대로 모든 IP에서 열립니다.',
    'err.set.agentip': 'IP 주소가 올바르지 않습니다.',
    'set.addrs.extra': '추가로 알릴 주소 (한 줄에 하나, 포트는 빼도 됨)', 'set.addrs.auto': '이 PC의 이름과 지금 IP도 알림', 'set.addrs.now': '지금 알리는 주소:',
    'set.addrs.got': '이 목록을 받은 PC: {0} / {1}', 'set.addrs.howto': '서버 IP를 바꾸는 순서',
    'set.addrs.step1': '새 IP(또는 바뀌지 않는 이름)를 위 칸에 넣고 저장합니다.',
    'set.addrs.step2': '"이 목록을 받은 PC"가 전체 대수가 될 때까지 기다립니다. 켜져 있는 PC는 몇 초, 꺼진 PC는 켜질 때 받습니다.',
    'set.addrs.step3': '서버 PC의 IP를 바꿉니다. 에이전트는 30초쯤 뒤 새 주소로 다시 연결합니다.',
    'set.addrs.step4': '모두 다시 연결되면 옛 주소는 지워도 됩니다. 방화벽 규칙은 같은 서브넷만 받으므로, PC들과 서버가 다른 서브넷이 되면 방화벽 규칙도 고쳐야 합니다.',
    'set.upd': '에이전트 자동 업데이트', 'set.upd.ver': '서버에 있는 에이전트', 'set.upd.sha': 'SHA-256', 'set.upd.uptodate': '이 버전 이상인 PC: {0} / {1}',
    'set.upd.auto': '새 버전이 있으면 모든 PC를 자동으로 업데이트',
    'set.upd.help': '서버를 --update로 바꾸면 옆의 에이전트도 새 버전이 됩니다. 에이전트는 서명된 응답으로 받은 SHA-256과 맞을 때만 설치하고, 새 버전이 시작되지 않으면 이전 버전으로 되돌립니다. 꺼 두어도 PC 탭에서 골라 "에이전트 업데이트"를 할 수 있습니다.',
    'set.upd.warn': '업데이트는 서버가 모든 PC에서 프로그램을 SYSTEM 권한으로 바꾸는 일입니다. 서버 PC와 대시보드 비밀번호를 잘 지켜 주세요. 1.4.0보다 오래된 에이전트는 한 번은 그 PC에서 직접 --update 해야 합니다.',
    'act.upgrade': '에이전트 업데이트', 'confirm.upgrade': '{0}대의 에이전트를 서버에 있는 버전으로 업데이트할까요?\n각 PC에서 에이전트가 몇 초 동안 다시 시작됩니다.',
    'upd.sent': '업데이트를 요청했습니다 ({0}대).', 'upd.none': '업데이트할 PC가 없습니다 (이미 최신입니다).', 'upd.avail': '새 버전 있음', 'upd.pending': '업데이트 대기',
    'ev.agent.update': '에이전트 업데이트 시작: {1} → {0}', 'ev.agent.update.fail': '에이전트 업데이트 실패 ({0}): {1}',
    'err.package': '서버 옆에 에이전트 파일이 없습니다.', 'err.set.addr': '주소 형식이 올바르지 않습니다 (예: 192.168.0.20, pd-server:8737).', 'err.set.addr.many': '추가 주소는 10개까지입니다.',
    'act.remove': 'PC 제거…',
    'bulk.unenroll.confirm': '{0}대의 에이전트를 해제하고 목록에서 제거할까요?\n각 PC에서 에이전트가 끈 실시간 보호를 켜고, 정책으로 넣은 제외와 바꾼 설정을 되돌린 뒤 스스로 지웁니다.',
    'bulk.unenroll.offline': '이 중 오프라인 {0}대는 15분 안에 켜지지 않으면 명령이 만료되어 목록에 남습니다. 그런 PC는 "목록에서만 삭제"를 쓰고, 그 PC에서 PolicyDrop.Agent.exe --uninstall 로 지우세요.',
    'bulk.unenroll.sent': '{0}대에 해제 명령을 보냈습니다. 처리되면 목록에서 사라집니다.',
    'bulk.forget.confirm': '{0}대를 목록에서만 삭제할까요?\n에이전트는 PC에 남고 서버가 거부합니다. 각 PC에서 PolicyDrop.Agent.exe --uninstall 로 지우세요.',
    'bulk.forget.done': '{0}대를 목록에서 삭제했습니다.',
    'pol.usage': '사용 현황', 'pol.usage.pcs': '이 정책을 쓰는 PC: {0}대 (직접 지정 {1}대 · 그룹에서 {2}대)',
    'pol.usage.nogroup': '이 정책을 쓰는 그룹이 없습니다.', 'pol.usage.show': '이 정책을 쓰는 PC 보기',
    'pol.usage.help': '정책은 PC 탭에서 지정합니다. 그룹을 골라 그룹 정책으로 정하거나, PC를 골라 "정책 지정…"을 쓰세요.',
    'pol.usage.new': '저장한 뒤 PC 탭에서 그룹이나 PC에 지정하세요.',
    // 로컬 그룹 정책
    'pol.needagent': '에이전트 {0} 필요', 'pol.needagent.next': '접속하면 {0}(으)로 업데이트 후 적용', 'pol.needagent.off': '에이전트 {0} 필요 (접속하면 업데이트해야 함)',
    'ver.last': '마지막 접속 버전 {0}', 'ver.now': '에이전트 {0}', 'pol.needagent.help': '이 정책의 로컬 그룹 정책은 이 버전 이상의 에이전트만 적용합니다. 에이전트를 업데이트하세요.',
    'gpo.title': '로컬 그룹 정책 (관리 템플릿)', 'gpo.help': '각 PC의 로컬 그룹 정책(gpedit의 컴퓨터 구성)에 씁니다. 정책에서 빼거나 정책을 해제하면 원래 상태로 되돌립니다. 도메인 그룹 정책이 같은 항목을 정하면 도메인 쪽이 이깁니다.',
    'gpo.add': '그룹 정책 추가…', 'gpo.edit': '편집', 'gpo.edit.title': '그룹 정책 편집', 'gpo.none': '없음', 'gpo.enabled': '사용', 'gpo.disabled': '사용 안 함',
    'gpo.search': '정책 이름 검색', 'gpo.root': '관리 템플릿', 'gpo.loading': '불러오는 중…', 'gpo.pick': '왼쪽에서 정책을 고르세요.', 'gpo.results': '{0}개 찾음 (최대 200개)',
    'gpo.options': '옵션', 'gpo.explain': '설명', 'gpo.put': '정책에 넣기', 'gpo.apply': '바꾸기', 'gpo.cancel': '취소', 'gpo.added': '정책에 넣었습니다. 저장해야 적용됩니다.',
    'gpo.pairs': '한 줄에 하나: 이름=값', 'gpo.lines': '한 줄에 하나', 'gpo.count': '{0}개',
    'err.gpo.required': '필수 옵션을 입력하세요.', 'err.gpo.number': '숫자를 입력하세요.', 'err.gpo.range': '허용 범위를 벗어났습니다.', 'err.gpo.text': '값이 너무 길거나 올바르지 않습니다.',
    'err.gpo.choice': '선택 값이 올바르지 않습니다.', 'err.gpo.pair': '"이름=값" 형식으로 입력하세요.', 'err.gpo.state': '사용 또는 사용 안 함을 고르세요.',
    'err.gpo.unknown': '서버 PC의 관리 템플릿(ADMX)에 없는 정책입니다.', 'err.gpo.catalog': '서버 PC에서 관리 템플릿(ADMX)을 읽을 수 없습니다.',
    'is.gpo.read': '로컬 그룹 정책을 읽지 못했습니다: {0}', 'is.gpo.write': '로컬 그룹 정책을 쓰지 못했습니다: {0}', 'is.gpo.refresh': '그룹 정책 새로 고침 실패: {0}',
    'is.gpo.differs': '그룹 정책 값이 다릅니다: {0} (지금 {1}) — 도메인 그룹 정책이 덮어썼을 수 있습니다.',
    'ev.gpo.applied': '로컬 그룹 정책 적용 ({0}개 항목)',
    // PC 표 정렬·선택·나무
    'sel.menu': '선택…', 'sel.online': '온라인만 선택', 'sel.offline': '오프라인만 선택', 'sel.all': '모두 선택', 'sel.none': '선택 해제', 'sel.invert': '선택 반전',
    'grp.count.title': '온라인 {0}대 / 전체 {1}대', 'tree.expand': '펼치기', 'tree.collapse': '접기',
    // 확인 창·메뉴·알림
    'toast.close': '알림 닫기', 'ask.cancel': '취소', 'ask.discard': '변경 버리기', 'ask.full': '전체 검사 시작', 'ask.clean': '위협 제거', 'ask.off': '실시간 보호 끄기',
    'ask.offline': '오프라인 검사 시작', 'ask.restore': '격리 항목 복원', 'ask.excl.remove': '제외 제거', 'ask.unenroll': '에이전트 해제 ({0}대)', 'ask.forget': '목록에서 삭제 ({0}대)',
    'ask.assign': '정책 지정', 'ask.inherit': '그룹 정책 따르기', 'ask.unassign': '정책 해제', 'ask.move': '그룹으로 옮기기', 'ask.grp.delete': '그룹 삭제', 'ask.pol.delete': '정책 삭제', 'ask.revoke': '코드 폐기',
    'act.more': '더 보기…', 'grp.legend': '숫자: 온라인 / 전체', 'tree.toggle': '{0} 하위 그룹', 'pcs.filter.clear': '모든 PC 보기',
    // 자동 새로 고침·칸 이름·관리 기록
    'auto.refresh': '자동 새로 고침', 'auto.refresh.on': '켜짐 — 눌러서 멈춤', 'auto.refresh.off': '꺼짐 — 눌러서 다시 시작',
    'lbl.ev.type': '기록 종류', 'lbl.excl.kind': '제외 {0} 종류', 'lbl.excl.value': '제외 {0} 값', 'lbl.excl.remove': '제외 {0} 삭제',
    'lbl.excl.kind1': '제외 종류', 'lbl.excl.value1': '제외할 값', 'lbl.app': '허용 앱 {0}', 'lbl.app.remove': '허용 앱 {0} 삭제',
    'lbl.asr.id': '사용자 지정 규칙 {0} GUID', 'lbl.asr.act': '사용자 지정 규칙 {0} 동작', 'lbl.asr.remove': '사용자 지정 규칙 {0} 삭제',
    'lbl.gpo.remove': '"{0}" 빼기', 'lbl.asr.rule': '규칙', 'lbl.asr.action': '동작', 'gpo.state': '상태',
    'pol.list.count': '{0}대', 'en.revoke.n': '코드 {0} 폐기', 'set.save.all': '모든 설정 저장',
    'audit.setup': '처음 비밀번호 설정', 'audit.login': '로그인', 'audit.login.failed': '로그인 실패', 'audit.password': '비밀번호 바꿈', 'audit.password.reset': '비밀번호 초기화',
    'audit.command': '명령', 'audit.assign': '정책 지정', 'audit.rename': '이름 바꿈', 'audit.unenroll': '에이전트 해제', 'audit.forget': '목록에서 삭제', 'audit.removed': '해제 완료',
    'audit.policy.create': '정책 만듦', 'audit.policy.update': '정책 고침', 'audit.policy.delete': '정책 삭제',
    'audit.group.create': '그룹 만듦', 'audit.group.update': '그룹 고침', 'audit.group.delete': '그룹 삭제', 'audit.group.move': '그룹으로 옮김',
    'audit.enroll': 'PC 등록', 'audit.enroll.code': '등록 코드 만듦', 'audit.enroll.rejected': '등록 거부', 'audit.enroll.revoke': '등록 코드 폐기', 'audit.enroll.installer': '설치 파일 받음',
    'en.setup.fw': '설치할 때 그 PC의 Windows 방화벽에 에이전트 허용 규칙(서버로 나가는 연결, LAN 찾기 응답)도 넣습니다.',
    'en.setup': '설치 파일 받기 (코드 {0} 포함)', 'en.setup.help': '서버 주소와 등록 코드가 들어 있는 exe입니다. 관리할 PC에서 더블클릭하면 관리자 권한을 묻고 설치·등록합니다. 배포 도구·스크립트에서는 관리자로 "--setup"을 붙여 실행하세요 (창을 잡아 두지 않음).',
    'en.setup.warn': '이 파일을 가진 사람은 누구나 이 코드로 PC를 등록할 수 있습니다. 사용 횟수·기간을 제한하거나 "승인 필요" 코드를 쓰세요.', 'img.setup': '이미지용 설치 파일 받기 (코드 {0} 포함)',
    'audit.settings': '설정 바꿈', 'audit.agent.upgrade': '에이전트 업데이트 요청',
    // 승인 대기·이미지 배포
    'appr.title': '승인 대기 ({0})', 'appr.help': '"승인 필요" 코드로 등록한 PC입니다. 승인하기 전에는 명령·정책·업데이트를 받지 않고 PC 목록에도 나오지 않습니다. 이름·IP·OS를 확인하고 승인하세요.',
    'appr.group': '승인할 때 그룹', 'appr.group.keep': '코드에서 정한 그룹 그대로', 'appr.approve': '선택한 PC 승인', 'appr.reject': '선택한 PC 거부',
    'appr.none': '승인을 기다리는 PC가 없습니다.', 'appr.col.where': 'IP · 들어갈 그룹', 'appr.col.code': '등록 코드 메모', 'appr.col.when': '등록 요청',
    'appr.machine': 'MachineGuid {0}…', 'appr.mac': 'MAC {0}', 'd.mac': 'MAC 주소', 'appr.into': '→ {0}', 'appr.approved': '{0}대를 승인했습니다.', 'appr.rejected': '{0}대를 거부했습니다.',
    'appr.reject.confirm': '{0}대의 등록을 거부할까요?\n목록에서 지워지고 그 에이전트는 서버가 거부합니다. 그 PC에서 PolicyDrop.Agent.exe --uninstall 로 지우세요.',
    'ask.reject': '등록 거부 ({0}대)', 'pcs.approvals': '승인을 기다리는 PC가 {0}대 있습니다.', 'pcs.approvals.go': '승인 대기 보기',
    'en.h720': '30일', 'en.h0': '폐기할 때까지', 'en.group': '들어갈 그룹', 'en.approval': '관리자가 승인해야 등록 (이미지 배포에 권장)',
    'en.approval.help': '이 코드로 등록한 PC는 "승인 대기"에 나타나고, 승인해야 관리가 시작됩니다. 코드가 새어도 모르는 PC가 들어오지 않습니다.',
    'en.tag.approval': '승인 필요', 'en.tag.group': '그룹: {0}', 'en.one': '한 대씩 설치',
    'en.addr': '에이전트가 연결할 서버 주소', 'en.addr.auto': '자동 (LAN에서 찾기)', 'en.addr.help': '설치할 PC가 닿는 주소를 고르세요. 서버 방화벽은 같은 서브넷만 허용하므로 VPN 주소(100.x 등)는 보통 연결되지 않습니다. 설치 파일·명령에 이 주소가 들어갑니다.',
    'img.title': '이미지로 배포', 'img.step1': '"폐기할 때까지"와 "관리자가 승인해야 등록"을 고르고 코드를 만듭니다. 들어갈 그룹도 정할 수 있습니다.',
    'img.step2': '이미지를 만들 PC에서 아래 명령을 마지막 단계로 실행합니다(sysprep 직전). 이 PC에서는 등록하지 않습니다.',
    'img.step3': '이미지를 배포합니다. 각 PC는 새 컴퓨터 이름으로 처음 시작할 때 등록을 요청합니다.',
    'img.step4': '위 "승인 대기"에서 이름·IP를 확인하고 승인합니다.',
    'img.nocode': '이미지용 코드가 없습니다. 위에서 "폐기할 때까지"·"관리자가 승인해야 등록"으로 코드를 만드세요.',
    'img.noapproval': '이 코드는 승인 없이 바로 등록됩니다. 이미지에 넣는 코드는 승인이 필요하도록 만드는 것이 안전합니다.',
    'img.warn': '이미 등록된 PC로 이미지를 만들지 마세요(복제본이 같은 키를 나눠 가짐). 먼저 PolicyDrop.Agent.exe --uninstall 한 뒤 --image 로 설치하세요. 복제한 PC들은 컴퓨터 이름이 서로 달라야 합니다.',
    'audit.enroll.approve': '등록 승인', 'audit.enroll.reject': '등록 거부',
  },
  en: {
    'tab.pcs': 'PCs', 'tab.policies': 'Policies', 'tab.events': 'Events', 'tab.enroll': 'Add PCs', 'tab.settings': 'Settings',
    'logout': 'Sign out',
    'login.title': 'Sign in to the dashboard', 'login.pw': 'Password', 'login.go': 'Sign in',
    'setup.title': 'Set the dashboard password', 'setup.desc': 'This is the first run. Choose a password for this dashboard (8 characters or more).',
    'setup.pw2': 'Confirm password', 'setup.go': 'Set password and start', 'setup.mismatch': 'The passwords do not match.',
    'setup.remote': 'The first password can only be set on the server PC. Open http://localhost:{0}/ there.',
    'err.login': 'Please sign in.', 'err.login.wrong': 'Wrong password.', 'err.login.locked': 'Too many attempts. Locked for 5 minutes.',
    'err.pw.short': 'The password must be at least 8 characters.', 'err.pw.long': 'The password is too long.',
    'err.csrf': 'Your session changed. Reload the page.', 'err.network': 'Cannot reach the server. Check that the PolicyDrop service is running on the server PC, then try again.',
    'err.cmd.value': 'The value is empty or invalid.', 'err.cmd.path': 'Enter a path to scan.', 'err.pol.name': 'Enter a policy name.',
    'err.name': 'Check the name (1–64 characters).', 'err.generic': 'Could not complete the request ({0}). Reload the page and try again.',

    'pcs.title': 'PCs', 'pcs.count': '{0} PCs · {1} online', 'pcs.empty': 'No PCs yet. Install the agent from the "Add PCs" tab.',
    'pcs.sel': '{0} selected', 'pcs.selnone': 'Select PCs to act on several at once',
    'pcs.pol.all': 'All', 'pcs.pol.empty': 'No PCs use this policy.', 'pcs.pol.edit': 'Edit this policy', 'pcs.pol.strict': 'removing outside exclusions',
    'col.name': 'Name', 'col.conn': 'Connection', 'col.rtp': 'Real-time protection', 'col.sig': 'Protection updates', 'col.scan': 'Last scan', 'col.policy': 'Policy', 'col.work': 'Activity',
    'act.on': 'Turn on real-time protection', 'act.off': 'Turn off real-time protection…', 'act.quick': 'Quick scan', 'act.full': 'Full scan', 'act.sig': 'Update protection',
    'act.assign': 'Assign policy…', 'act.assign.none': '(No policy)', 'act.refresh': 'Refresh status', 'act.custom': 'Scan this path',
    'dur.30': '30 min', 'dur.60': '1 hour', 'dur.120': '2 hours', 'dur.240': '4 hours', 'dur.0': 'Until turned on',
    'confirm.off': 'Turn off real-time protection on {0} PC(s) ({1})?\nThe agent turns it back on when the time is up.',
    'confirm.off.0': 'Turn off real-time protection on {0} PC(s) until turned on?\nIt stays off until you turn it on from the dashboard.',
    'confirm.full': 'Start a full scan on {0} PC(s)? It can take hours and slow the PC down.',
    'confirm.assign': 'Assign policy "{1}" to {0} PC(s)?',
    'confirm.unassign': 'Remove the policy from {0} PC(s) (no group policy either)? Exclusions added by the policy are removed from each PC.',
    'confirm.inherit': 'Make {0} PC(s) follow their group policy?', 'act.assign.inherit': '(Follow group policy)',
    'sent': 'Command sent ({0} PCs).', 'saved': 'Saved.',

    'online': 'Online', 'offline': 'Offline', 'seen': '{0} ago',
    'rtp.on': 'On', 'rtp.off': 'Off', 'rtp.unknown': 'Unknown', 'rtp.until': 'back on at {0}', 'rtp.indef': 'until turned on',
    'tamper': 'Tamper Protection', 'tamper.on': 'Tamper Protection on — cannot turn off', 'def.off': 'Defender off — other antivirus in use', 'def.other': 'In use: {0}', 'def.mode': 'Defender mode: {0}',
    'pol.defoff': 'Defender off — ASR not applied', 'pol.defoff.help': 'While another antivirus is in use, Defender does not run ASR rules, so they are not applied. They apply automatically once the other antivirus is removed.',
    'is.def.off.asr': 'ASR: not applied because Defender is off (other antivirus: {0}). Applies automatically once it is removed.', 'rtp.locked': 'Org policy: fixed {0}',
    'sig.age': '{0} days old', 'sig.today': 'today', 'never': 'never',
    'scan.quick': 'Quick scan', 'scan.full': 'Full scan', 'scan.custom': 'Custom scan', 'scan.other': 'Scan',
    'pol.none': 'None', 'pol.ok': 'Applied', 'pol.issue': '{0} issue(s)', 'pol.sync': 'Sending', 'pol.wait': 'Waiting to apply',
    'busy.scan:quick': 'Quick scan running', 'busy.scan:full': 'Full scan running', 'busy.scan:custom': 'Scan running', 'busy.sigupdate': 'Updating',
    'pending': '{0} command(s) queued',

    'd.close': 'Close', 'd.rename': 'Rename', 'd.rename.prompt': 'New name', 'd.status': 'Status', 'd.actions': 'Actions',
    'd.os': 'Windows', 'd.user': 'Signed-in user', 'd.ip': 'IP address', 'd.agent': 'Agent', 'd.enrolled': 'Enrolled', 'd.lastseen': 'Last seen',
    'd.rtp': 'Real-time protection', 'd.sig': 'Protection updates', 'd.engine': 'Engine / platform', 'd.quick': 'Last quick scan', 'd.full': 'Last full scan',
    'd.policy': 'Policy', 'd.policy.applied': 'applied {0}', 'd.busy': 'In progress', 'd.custom.ph': 'e.g. D:\\Backup',
    'd.excl': 'Exclusions', 'd.excl.paths': 'Files & folders', 'd.excl.procs': 'Processes', 'd.excl.exts': 'Extensions', 'd.excl.none': 'None',
    'd.excl.hidden': 'An organization policy hides the exclusion list.', 'd.excl.ignored': 'An organization policy ignores local exclusions, so added exclusions do not take effect.',
    'd.excl.add': 'Add', 'd.excl.value.ph': 'Path, process name or extension', 'd.excl.rt': 'Exclude from real-time protection only (recommended)',
    'd.excl.rt.help': 'Skipped on copy/open only; manual and scheduled scans still check it. Defender platform 4.18.2205.7 or later.',
    'd.excl.remove': 'Remove', 'd.excl.confirm': 'Remove this exclusion?\n{0}',
    'scope.rt': 'Real-time only', 'scope.all': 'All scans', 'scope.cond': 'Conditional',
    'd.cmds': 'Commands', 'd.events': 'Recent events', 'd.danger': 'Remove PC',
    'd.unenroll': 'Unenroll agent and remove', 'd.unenroll.help': 'The agent turns real-time protection back on if it turned it off, removes policy exclusions, then deletes its own service. The PC must be online.',
    'd.unenroll.confirm': 'Unenroll the agent on "{0}" and remove it from the list?',
    'd.forget': 'Remove from list only', 'd.forget.help': 'Use when the PC cannot be reached. The agent stays and the server rejects it. Remove it on the PC with PolicyDrop.Agent.exe --uninstall.',
    'd.forget.confirm': 'Remove "{0}" from the list? The agent stays on the PC.',
    'col.time': 'Time', 'col.cmd': 'Command', 'col.state': 'State', 'col.result': 'Result', 'col.pc': 'PC', 'col.event': 'Event', 'col.by': 'By',
    'st.pending': 'Queued', 'st.sent': 'Delivered', 'st.running': 'Running', 'st.done': 'Done', 'st.failed': 'Failed', 'st.expired': 'Expired', 'st.expired.help': 'The PC did not pick up the command within 15 minutes, or no result came back within 12 hours.',

    'cmd.refresh': 'Refresh status', 'cmd.rtp.on': 'Turn on real-time protection', 'cmd.rtp.off': 'Turn off real-time protection ({0})', 'cmd.excl.add': 'Add exclusion: {0}', 'cmd.excl.remove': 'Remove exclusion: {0}',
    'cmd.scan': '{0}', 'cmd.sigupdate': 'Update protection', 'cmd.unenroll': 'Unenroll agent',

    'by.local': 'PC admin', 'evt.local': 'PC admin sign-in',
    'ev.local.unlock': '{0} signed in as PC admin ({1} min)', 'ev.local.lock': 'PC admin sign-in ended ({0}) — changed settings put back', 'ev.local.fail': 'Wrong PC admin password from {0} (attempt {1})',
    'lk.user': 'locked', 'lk.logoff': 'signed out', 'lk.screenlock': 'screen locked', 'lk.disconnect': 'disconnected', 'lk.timeout': 'timed out', 'lk.tray': 'tray closed', 'lk.restart': 'service restarted',
    'set.la': 'PC admin password', 'set.la.help': 'Signing in with this password from the tray icon on a PC allows changing that PC\'s real-time protection and exclusions and running scans for {0} minutes. Signing out, locking the screen or timing out puts changed settings back and the policy applies again. Without it, nobody can sign in from the tray.',
    'set.la.on': 'Set', 'set.la.off': 'Not set', 'set.la.new': 'New PC admin password (8+ characters)', 'set.la.save': 'Save', 'set.la.clear': 'Clear',
    'set.la.saved': 'PC admin password saved. Each PC receives it on its next connection.', 'set.la.cleared': 'PC admin password cleared.',
    'set.la.warn': 'The password hash is stored on every PC. Use a different value from the dashboard password.', 'err.localadmin.short': 'Use at least 8 characters.',
    'audit.localadmin.set': 'PC admin password set', 'audit.localadmin.clear': 'PC admin password cleared',
    'set.bk': 'Backup', 'set.bk.dir': 'Backup folder (on the server PC)', 'set.bk.go': 'Back up now', 'set.bk.done': 'Backed up: {0}',
    'set.bk.help': 'Copies settings, PCs, policies, groups, logs and the server keys into a dated folder inside this folder. Use another disk in case the server PC fails. For restoring and daily backups see "Server backup and restore" in the README.',
    'set.bk.warn': 'The backup holds the server keys, so it is locked to administrators. Places that cannot be locked (FAT32/exFAT USB, network folders) are refused.',
    'set.bk.remote': 'The backup holds the server keys, so it can only be made from the dashboard opened on the server PC.',
    'err.backup.local': 'Backups can only be made from the dashboard on the server PC.', 'err.backup.path': 'Enter a drive path on the server PC, such as D:\\Backup.', 'err.backup.failed': 'Backup failed.',
    'audit.backup': 'Server data backed up',
    'by.server': 'Dashboard', 'by.policy': 'Policy', 'by.timer': 'Timer', 'by.external': 'External', 'by.gpo': 'Group Policy', 'by.agent': 'Agent',
    'ev.agent.start': 'Agent started ({0})', 'ev.agent.enrolled': 'Enrolled with the server', 'ev.agent.error': 'Error: {0}',
    'ev.rtp.on': 'Real-time protection on', 'ev.rtp.off': 'Real-time protection off', 'ev.rtp.off.min': 'Real-time protection off ({0})',
    'ev.excl.add': '{0} exclusion added: {1}', 'ev.excl.remove': '{0} exclusion removed: {1}',
    'ev.threat': 'Threat detected: {0}', 'ev.threat.action': 'Threat action ({1}): {0}',
    'ev.scan.done': '{0} finished', 'ev.scan.fail': '{0} failed: {1}',
    'ev.sig.done': 'Protection updated: {0}', 'ev.sig.same': 'Protection update: already up to date ({0})', 'ev.sig.fail': 'Protection update failed: {0}',
    'ev.policy.applied': 'Policy applied: {0} ({1})', 'ev.policy.issue': 'Policy issue: {0}', 'ev.schedule.set': 'Scheduled scan set: {0}',
    'kind.Paths': 'File/folder', 'kind.Processes': 'Process', 'kind.Extensions': 'Extension',

    'e.E_TAMPER': 'Tamper Protection is on, so this cannot be changed. Turn it off in Windows Security on that PC first.',
    'e.E_POLICY': 'Fixed by an organization policy ({0}).',
    'e.E_NOCHANGE': 'The command ran but the state did not change (check Tamper Protection and organization policy).',
    'e.E_BUSY': 'Another task is running ({0}).', 'e.E_KIND': 'Invalid exclusion type.', 'e.E_VALUE': 'Invalid value.', 'e.E_UNKNOWN': 'This agent does not know the command ({0}).',
    'i.W_IGNORED': 'Added, but an organization policy ignores local exclusions.', 'i.W_POLICY': 'This item is in the policy, so it will be added again on the next policy run.',
    'i.already-off': 'Already off; only the turn-on time changed.', 'i.uptodate': 'Already up to date.',

    'is.excl.fail': '{0} exclusion "{1}" failed: {2}', 'is.excl.ignored': 'An organization policy ignores local exclusions (not applied).',
    'is.rtp.locked': 'Real-time protection is turned off by an organization policy ({0}).', 'is.rtp.loop': 'Stopped turning real-time protection back on (more than 3 times in 10 minutes — another program keeps turning it off?).',
    'is.rtp.fail': 'Could not turn on real-time protection: {0}', 'is.locked': '{0}: fixed by organization policy ({1})',
    'is.schedule.fail': 'Scheduled scan setting failed: {0}', 'is.sig.stale': 'Protection updates are {0} days old.',
    'pref.ScanScheduleDay': 'Scheduled scan day', 'pref.ScanScheduleTime': 'Scheduled scan time', 'pref.ScanParameters': 'Scheduled scan type',

    'pol.title': 'Policies', 'pol.new': 'New policy', 'pol.empty': 'No policies yet. Create one with "New policy".',
    'pol.help': 'A policy is the Defender configuration PCs should keep. Agents remember it and keep enforcing it even when the server is unreachable.',
    'pol.name': 'Name', 'pol.rtp': 'Keep real-time protection on', 'pol.rtp.help': 'If it is off, the agent turns it back on — except while it was turned off for a set time from the dashboard.',
    'pol.excl': 'Exclusions', 'pol.excl.help': 'Only exclusions added by the policy are managed. Removing one from the policy removes it from the PCs; exclusions that were already on a PC are left alone.',
    'pol.excl.add': 'Add exclusion', 'pol.excl.none': 'None',
    'pol.sched': 'Manage scheduled scan', 'pol.sched.day': 'Day', 'pol.sched.time': 'Time', 'pol.sched.type': 'Type',
    'pol.sched.help': 'Runs with Windows automatic maintenance and may start later than the set time.',
    'pol.sig': 'Update when protection updates are old', 'pol.sig.off': 'Not managed', 'pol.sig.days': 'Older than {0} days',
    'pol.save': 'Save', 'pol.delete': 'Delete', 'pol.delete.confirm': 'Delete policy "{0}"? Exclusions it added are removed from the PCs that used it.',
    'pol.version': 'Version {0} · changed {1}', 'pol.unsaved': 'Unsaved changes', 'pol.discard': 'Discard unsaved policy changes?',
    'day.0': 'Every day', 'day.1': 'Sunday', 'day.2': 'Monday', 'day.3': 'Tuesday', 'day.4': 'Wednesday', 'day.5': 'Thursday', 'day.6': 'Friday', 'day.7': 'Saturday', 'day.8': 'Never',
    'stype.1': 'Quick scan', 'stype.2': 'Full scan',

    'ev.title': 'Events', 'ev.filter.pc': 'All PCs', 'ev.filter.type': 'All types', 'ev.search': 'Search', 'ev.empty': 'No events.',
    'ev.day': 'End date', 'ev.span': 'Range', 'ev.span.1': 'That day', 'ev.span.7': '7 days', 'ev.span.30': '30 days', 'ev.span.all': 'Whole retention',
    'ev.more': 'Showing only the latest {0}. Narrow by PC, type, search or range.', 'ev.keep': 'Logs kept {0} days · oldest {1}', 'ev.auto': 'Refreshes automatically only when showing today alone.',
    'd.events.all': 'All events',
    'set.keep': 'Keep PC logs (days)', 'set.keep.help': 'PC events are stored in one file per day; days older than this are deleted. Logs now use {0}.',
    'set.keep.cut': 'Reducing to {0} days deletes older events right away. Continue?', 'err.set.keep': 'Keep PC logs for 1 to 3650 days.',
    'set.cap': 'Max PC log size (GB, 0 = no limit)', 'set.cap.help': 'When exceeded, the oldest days are deleted even within the retention period and the audit log notes it. Stops a flood of events from filling the disk.',
    'set.cap.cut': 'Lowering to {0} GB deletes the oldest events over it right away. Continue?', 'err.set.cap': 'Max PC log size must be 0 to 100000 GB.', 'audit.events.cap': 'Events deleted by size cap',
    'evt.threat': 'Threats', 'evt.rtp': 'Real-time protection', 'evt.excl': 'Exclusions', 'evt.scan': 'Scans', 'evt.sig': 'Protection updates', 'evt.policy': 'Policy', 'evt.agent': 'Agent', 'evt.net': 'Network protection', 'evt.asr': 'ASR rules',
    'ev.asr.block': 'ASR "{0}" blocked: {1}', 'ev.asr.audit': 'ASR "{0}" (audit): {1} — would have been blocked',
    'ev.net.block': 'Network protection blocked a connection to {0}', 'ev.net.audit': 'Network protection (audit): connection to {0} — would have been blocked', 'ev.net.proc': 'program: {0}',

    'en.title': 'Add PCs', 'en.step1': '1. Create an enrollment code', 'en.step2': '2. Install the agent on the PC', 'en.codes': 'Enrollment codes',
    'en.hours': 'Valid for', 'en.h1': '1 hour', 'en.h24': '24 hours', 'en.h168': '7 days', 'en.uses': 'Uses', 'en.uses.0': 'Unlimited', 'en.uses.1': '1 PC', 'en.uses.10': '10 PCs',
    'en.note': 'Note (optional)', 'en.create': 'Create code', 'en.none': 'No enrollment codes. Create one above.',
    'en.code': 'Code', 'en.expires': 'Expires', 'en.used': 'Used', 'en.revoke': 'Revoke', 'en.revoke.confirm': 'Revoke this code? PCs already enrolled are not affected.',
    'en.active': 'Active', 'en.inactive': 'Expired',
    'en.dl': 'Download agent', 'en.dl.none': 'PolicyDrop.Agent.exe is not next to the server exe, so no download is offered. Copy it yourself.',
    'en.sha': 'SHA-256',
    'en.inst': 'On the PC, open an elevated command prompt and run:', 'en.inst.auto': 'On the same subnet you can also let it find the server on the LAN:',
    'en.inst.nocode': 'Create an enrollment code first.', 'en.copy': 'Copy', 'en.copied': 'Copied.',
    'en.what': 'The agent installs as the "PolicyDrop Agent" service (LocalSystem) and connects out to the server. Only the server needs open firewall ports (TCP {0}, UDP {1}, same subnet only).',
    'en.notes': 'Real-time protection turned off by the agent and policy exclusions are reverted by "PolicyDrop.Agent.exe --uninstall" or "Unenroll agent" in the dashboard.',

    'set.title': 'Settings', 'set.server': 'Server', 'set.host': 'Computer name', 'set.addr': 'LAN addresses', 'set.port': 'HTTP port', 'set.udp': 'LAN discovery (UDP)',
    'set.data': 'Data folder', 'set.version': 'Version', 'set.access': 'Access',
    'set.remote': 'Allow opening the dashboard from other PCs on the LAN', 'set.remote.warn': 'The dashboard uses unencrypted HTTP. Others on the same network could see the password and the page contents. Only turn this on in a network you trust.',
    'set.disc': 'Answer LAN discovery (agents can find the server without its address)', 'set.save': 'Save',
    'set.pw': 'Change password', 'set.pw.old': 'Current password', 'set.pw.new': 'New password', 'set.pw.go': 'Change', 'set.pw.done': 'Password changed. Other sign-ins were ended.',
    'set.pw.reset': 'Forgot it? Run "PolicyDrop.Server.exe --reset-password" on the server PC.',
    'set.audit': 'Admin log', 'set.audit.ip': 'IP', 'set.audit.action': 'Action', 'set.audit.detail': 'Detail',

    'act.clean': 'Remove active threats', 'act.offline': 'Offline scan',
    'confirm.clean': 'Clean or remove all active threats on {0} PC(s)?',
    'confirm.offline': 'Start a Microsoft Defender Offline scan on "{0}"?\n\nThe PC restarts shortly and is unusable for about 15 minutes. Unsaved work is lost.',
    'cmd.threat.clean': 'Remove active threats', 'cmd.threat.restore': 'Restore from quarantine: {0}', 'cmd.scan.offline': 'Offline scan', 'cmd.excl.timed': '{0} · removed after {1}',
    'busy.threat.clean': 'Removing threats', 'scan.offline': 'Offline scan',
    'i.W_EXISTS': 'The exclusion already existed, so no time limit was set (it stays).', 'i.W_REBOOT': 'The PC restarts shortly for the offline scan.',
    'i.W_RESTORED': 'Restored. It may be detected again unless excluded.', 'i.T_NONE': 'No active threats.', 'i.T_CLEAN': 'Active threats {0} → {1}',
    'd.excl.dur': 'Duration', 'dur.keep': 'Keep', 'dur.480': '8 hours', 'dur.1440': '1 day', 'd.excl.until': 'removed at {0}',
    'd.excl.dur.help': 'With a duration, the agent removes it at that time. Use this when Tamper Protection prevents turning off real-time protection.',
    'd.threats': 'Threats', 'd.threats.none': 'No threats recorded.', 'd.threats.active': '{0} active threat(s)', 'col.threat': 'Threat', 'col.sev': 'Severity', 'col.tstatus': 'Status', 'col.file': 'File',
    'd.restore': 'Restore', 'd.restore.confirm': 'Restore quarantined "{0}"?\n{1}\n\nIt may be malicious. A restored file can be detected again; add an exclusion if needed.',
    'sev.0': 'Unknown', 'sev.1': 'Low', 'sev.2': 'Moderate', 'sev.3': 'Moderate', 'sev.4': 'High', 'sev.5': 'Severe',
    'tst.0': 'Unknown', 'tst.1': 'Detected', 'tst.2': 'Cleaned', 'tst.3': 'Quarantined', 'tst.4': 'Removed', 'tst.5': 'Allowed', 'tst.6': 'Blocked',
    'tst.other': 'Status code {0}', 'tst.102': 'Quarantine failed', 'tst.103': 'Remove failed', 'tst.104': 'Allow failed', 'tst.105': 'Abandoned', 'tst.107': 'Block failed',

    'd.prot': 'Protection settings', 'prot.pua': 'Block potentially unwanted apps', 'prot.cfa': 'Ransomware protection', 'prot.apps': 'Allowed apps (ransomware protection)', 'prot.net': 'Network protection',
    'prot.cpu': 'Scan CPU limit', 'prot.rem': 'Scan removable drives', 'prot.asr': 'ASR rules', 'prot.on': 'On', 'prot.off': 'Off', 'prot.none': 'None',
    'mode.0': 'Off', 'mode.1': 'Block', 'mode.2': 'Audit', 'mode.3': 'Block disk modification only', 'mode.4': 'Audit disk modification only', 'mode.6': 'Warn',
    'pref.PUAProtection': 'PUA protection', 'pref.EnableControlledFolderAccess': 'Ransomware protection', 'pref.EnableNetworkProtection': 'Network protection',
    'pref.ScanAvgCPULoadFactor': 'Scan CPU limit', 'pref.DisableRemovableDriveScanning': 'Removable drive scanning',
    'is.pref.nochange': '{0}: applied but the value did not change (check organization policy and Tamper Protection).', 'is.pref.fail': '{0} failed: {1}',
    'is.asr.locked': 'ASR "{0}": fixed by organization policy ({1})', 'is.asr.fail': 'ASR "{0}" failed: {1}', 'is.asr.nochange': 'ASR "{0}": applied but did not change.',
    'is.cfa.fail': 'Allowed app "{0}" failed: {1}',
    'ev.pref.set': '{0}: {1}', 'ev.restore': 'restored', 'ev.asr.set': 'ASR {0}: {1}', 'ev.asr.removed': 'not configured',
    'ev.cfa.app.add': 'Ransomware protection allowed app added: {0}', 'ev.cfa.app.remove': 'Ransomware protection allowed app removed: {0}',
    'ev.threat.clean': 'Active threats removed: {0} → {1}', 'ev.threat.clean.fail': 'Removing active threats failed: {0}', 'ev.threat.restore': 'Restored from quarantine: {0}', 'ev.scan.offline': 'Offline scan started (PC restarts)',
    'ev.excl.timed': 'removed after {0}',
    'pol.prot': 'Protection settings', 'pol.prot.help': '"Not managed" leaves the PC setting alone. Settings changed by the policy remember their original value and are restored when removed from the policy or when the policy is unassigned. Tamper Protection does not cover these, so they can be changed while it is on.',
    'pol.unmanaged': 'Not managed',
    'pol.pua.help': 'Blocks unwanted apps such as adware and bundleware.',
    'pol.cfa.help': 'Stops apps that are not allowed from changing protected folders such as Documents and Pictures. Start with Audit, add apps that get blocked to the allowed apps, then switch to Block.',
    'pol.apps.add': 'Add allowed app', 'pol.apps.ph': 'e.g. C:\\Program Files\\App\\app.exe', 'pol.apps.none': 'None',
    'pol.net.help': 'Blocks connections to dangerous domains and IP addresses.',
    'pol.cpu.help': 'Average CPU share a scan may use. The Defender default is 50%.',
    'pol.rem.help': 'Also scan removable drives such as USB sticks during a full scan.',
    'prot.usb': 'Scan USB on insert', 'pol.usb.help': 'Scans a USB stick, SD card or USB hard disk/SSD as soon as it is plugged in. Results show in the log and the threat list. Large external disks can take a long time.',
    'prot.ss': 'SmartScreen (check apps and files)', 'pol.ss.help': 'Checks apps and files downloaded from the internet when they run. Set through Local Group Policy, so users cannot change it in Windows Security.',
    'prot.edge': 'SmartScreen (Microsoft Edge)', 'pol.edge.help': 'Phishing and malicious site blocking in Edge. Takes effect when Edge restarts.',
    'prot.hideui': 'Hide Virus & threat protection in Windows Security', 'pol.hideui.help': 'Users cannot open the Defender settings page in the Windows Security app (Local Group Policy). It shows while someone is signed in as PC admin from the tray and hides again on lock. It does not stop a local administrator using PowerShell.',
    'ev.ss.set': 'SmartScreen ({0}) → {1}', 'ss.win': 'Windows', 'ss.edge': 'Edge', 'ss.none': 'no policy',
    'err.pol.ss': 'Invalid SmartScreen value.', 'by.usb': 'USB inserted', 'ev.usb.scan': 'USB {0} inserted — scan started',
    'pol.asr': 'ASR rules (attack surface reduction)', 'pol.asr.help': 'Only the rules set here are managed. Start with Audit, check the events, then switch to Block. Requires real-time protection; some rules may not work on every Windows edition or license.',
    'pol.asr.custom': 'Other rule (GUID)', 'pol.asr.add': 'Add rule by GUID',
    'err.pol.asr': 'Invalid ASR rule GUID or action.', 'err.pol.app': 'Invalid allowed app path.', 'err.pol.cpu': 'The CPU limit is 5–100%.', 'err.cmd.minutes': 'Invalid duration.',

    'pol.strict': 'Remove exclusions not added by the policy or the dashboard (recommended for shared PCs)',
    'pol.strict.help': 'Removes exclusions that malware adds for itself (e.g. C:\\Windows \\System32) within seconds. Turning it on also removes other exclusions already on the PC, so add the ones to keep to the list above first. Exclusions set by organization policy (Group Policy, Intune) or from the dashboard are kept.',
    'pol.strict.state': 'Remove outside exclusions:', 'pol.preset': 'Recommended (USB malware)', 'pol.preset.audit': 'Add as Audit', 'pol.preset.block': 'Add as Block',
    'pol.preset.help': 'Turns on removing outside exclusions and scanning USB on insert, and adds the ASR rules "Block untrusted and unsigned processes that run from USB" and "Block use of copied or impersonated system tools". Start with Audit, check the events for legitimate programs, then switch to Block.',
    'pol.preset.state': 'Current values in this policy (including unsaved edits)', 'pol.preset.sum': '{1} of {0} recommended settings on', 'pol.preset.sum.audit': ' ({0} in Audit — logging only)',
    'pre.ok': '✓', 'pre.part': '△', 'pre.no': '✗', 'pre.on': 'On', 'pre.off': 'Off',
    'pol.preset.done': 'Recommended settings added. Save to apply.',
    'ev.excl.guard': '{0} exclusion outside the policy removed: {1}',
    'risk.space': 'trailing space (fake system folder)', 'risk.root': 'whole drive', 'risk.usb': 'removable drive', 'risk.system': 'Windows folder',
    'risk.lolbin': 'system tool', 'risk.ext': 'executable extension', 'risk.wild': 'wildcard',
    'risk.badge': '{0} suspicious exclusion(s)', 'ioc.badge': 'Signs of infection', 'd.ioc': 'Signs of infection', 'ioc.mockdir': 'Fake system folder: {0}',
    'd.ioc.help': 'PolicyDrop does not delete files. On that PC, delete it with the command below from an elevated prompt, then run a full scan. Remove any exclusion pointing to that folder first.',
    'is.guard.hidden': 'An organization policy hides the exclusion list, so outside exclusions cannot be checked.', 'is.guard.fail': 'Could not remove {0} exclusion "{1}" outside the policy: {2}',
    'grp.title': 'Groups', 'grp.new': 'New group', 'grp.none': 'Ungrouped', 'grp.move': 'Move to group…', 'grp.empty': 'No PCs in this group.',
    'grp.help': 'Pick a group to see only its PCs and change its name, place and policy. Subgroups and PCs inherit the group policy.',
    'grp.name': 'Name', 'grp.parent': 'Parent group', 'grp.top': '(Top level)', 'grp.pol.inherit': 'Follow parent group policy',
    'grp.inherit.from': 'Inherited policy: {0} ({1}).', 'grp.inherit.none': 'No policy is inherited from parent groups.',
    'grp.pol.help': 'A policy assigned directly to a PC wins over the group policy.', 'grp.child': 'Add subgroup',
    'grp.child.prompt': 'Name of the group to create under "{0}"', 'grp.new.prompt': 'New group name',
    'grp.delete.confirm': 'Delete group "{0}"?\nIts subgroups and PCs move up to the parent group.',
    'grp.move.confirm': 'Move {0} PC(s) to "{1}"?\nPCs that follow the group policy may get a different policy.',
    'd.group': 'Group', 'pol.src.pc': 'assigned directly', 'pol.src.group': 'group: {0}',
    'pol.groups': 'Groups using this policy: {0}',
    'err.grp.name': 'Enter a group name (up to 60 characters, no /).', 'err.grp.dup': 'A group with this name already exists here.', 'err.grp.cycle': 'A group cannot be moved under itself.',
    'err.grp.depth': 'Groups can be nested up to 8 levels.', 'err.grp.parent': 'Parent group not found.', 'err.group': 'Group not found.', 'err.policy': 'Policy not found.',
    'set.addrs': 'Announce server addresses', 'set.addrs.help': 'Agents remember these addresses and try them in turn when they cannot reach the server. Replies are signed with each PC key, so agents never move to another server.',
    'set.agentip': 'Server IP for agents', 'set.agentip.all': 'All IPs', 'set.agentip.gone': '{0} (not on this PC now)',
    'set.agentip.help': 'When set, only this IP is used: agent connections, LAN discovery replies, addresses announced to agents and setup files. Agent connections arriving on other IPs are refused and agents move on to the next address they know (this IP). The dashboard still opens on all IPs.',
    'err.set.agentip': 'The IP address is not valid.',
    'set.addrs.extra': 'Extra addresses to announce (one per line, port optional)', 'set.addrs.auto': 'Also announce this PC name and current IPs', 'set.addrs.now': 'Announced now:',
    'set.addrs.got': 'PCs with this list: {0} / {1}', 'set.addrs.howto': 'How to change the server IP',
    'set.addrs.step1': 'Add the new IP (or a name that does not change) above and save.',
    'set.addrs.step2': 'Wait until "PCs with this list" reaches the total. Online PCs get it in seconds; PCs that are off get it when they start.',
    'set.addrs.step3': 'Change the server PC IP. Agents reconnect to the new address after about 30 seconds.',
    'set.addrs.step4': 'When all are back, you can remove the old address. The firewall rules only accept the same subnet, so fix them if the PCs and server end up on different subnets.',
    'set.upd': 'Automatic agent updates', 'set.upd.ver': 'Agent on the server', 'set.upd.sha': 'SHA-256', 'set.upd.uptodate': 'PCs at this version or later: {0} / {1}',
    'set.upd.auto': 'Update all PCs automatically when a new version is available',
    'set.upd.help': 'Updating the server with --update also updates the agent next to it. Agents install it only if it matches the SHA-256 in the signed reply, and roll back if the new version does not start. With this off you can still pick PCs on the PCs tab and use "Update agent".',
    'set.upd.warn': 'Updates let the server replace a program on every PC with SYSTEM rights. Protect the server PC and the dashboard password. Agents older than 1.4.0 must be updated once with --update on the PC.',
    'act.upgrade': 'Update agent', 'confirm.upgrade': 'Update the agent on {0} PC(s) to the version on the server?\nThe agent restarts for a few seconds on each PC.',
    'upd.sent': 'Update requested ({0} PCs).', 'upd.none': 'No PCs to update (already up to date).', 'upd.avail': 'new version available', 'upd.pending': 'Update pending',
    'ev.agent.update': 'Agent update started: {1} → {0}', 'ev.agent.update.fail': 'Agent update failed ({0}): {1}',
    'err.package': 'There is no agent file next to the server.', 'err.set.addr': 'Invalid address (e.g. 192.168.0.20, pd-server:8737).', 'err.set.addr.many': 'Up to 10 extra addresses.',
    'act.remove': 'Remove PCs…',
    'bulk.unenroll.confirm': 'Unenroll the agent on {0} PC(s) and remove them from the list?\nEach agent turns real-time protection back on if it turned it off, reverts policy exclusions and settings, then deletes itself.',
    'bulk.unenroll.offline': '{0} of them are offline. If they do not come online within 15 minutes the command expires and they stay in the list. Use "Remove from list only" for those and run PolicyDrop.Agent.exe --uninstall on each PC.',
    'bulk.unenroll.sent': 'Unenroll sent to {0} PC(s). They disappear from the list once done.',
    'bulk.forget.confirm': 'Remove {0} PC(s) from the list only?\nThe agents stay on the PCs and the server rejects them. Run PolicyDrop.Agent.exe --uninstall on each PC.',
    'bulk.forget.done': '{0} PC(s) removed from the list.',
    'pol.usage': 'Usage', 'pol.usage.pcs': 'PCs using this policy: {0} ({1} assigned directly · {2} from groups)',
    'pol.usage.nogroup': 'No group uses this policy.', 'pol.usage.show': 'Show PCs using this policy',
    'pol.usage.help': 'Assign policies on the PCs tab: pick a group and set its policy, or pick PCs and use "Assign policy…".',
    'pol.usage.new': 'Save it, then assign it to groups or PCs on the PCs tab.',
    'pol.needagent': 'needs agent {0}', 'pol.needagent.next': 'updates to {0} on next connection, then applies', 'pol.needagent.off': 'needs agent {0} (update it when it connects)',
    'ver.last': 'last seen with {0}', 'ver.now': 'agent {0}', 'pol.needagent.help': 'Only agents of this version or later apply the Local Group Policy in this policy. Update the agent.',
    'gpo.title': 'Local Group Policy (Administrative Templates)', 'gpo.help': 'Written to each PC\'s Local Group Policy (Computer Configuration in gpedit). Removing it from the policy or unassigning the policy restores the previous state. A domain Group Policy that sets the same item wins.',
    'gpo.add': 'Add Group Policy…', 'gpo.edit': 'Edit', 'gpo.edit.title': 'Edit Group Policy', 'gpo.none': 'None', 'gpo.enabled': 'Enabled', 'gpo.disabled': 'Disabled',
    'gpo.search': 'Search policy names', 'gpo.root': 'Administrative Templates', 'gpo.loading': 'Loading…', 'gpo.pick': 'Pick a policy on the left.', 'gpo.results': '{0} found (up to 200)',
    'gpo.options': 'Options', 'gpo.explain': 'Help', 'gpo.put': 'Add to policy', 'gpo.apply': 'Apply', 'gpo.cancel': 'Cancel', 'gpo.added': 'Added to the policy. Save to apply.',
    'gpo.pairs': 'One per line: name=value', 'gpo.lines': 'One per line', 'gpo.count': '{0} item(s)',
    'err.gpo.required': 'Fill in the required option.', 'err.gpo.number': 'Enter a number.', 'err.gpo.range': 'Out of the allowed range.', 'err.gpo.text': 'The value is too long or invalid.',
    'err.gpo.choice': 'Invalid choice.', 'err.gpo.pair': 'Use the "name=value" format.', 'err.gpo.state': 'Choose Enabled or Disabled.',
    'err.gpo.unknown': 'This policy is not in the server PC\'s Administrative Templates (ADMX).', 'err.gpo.catalog': 'Cannot read the Administrative Templates (ADMX) on the server PC.',
    'is.gpo.read': 'Could not read the Local Group Policy: {0}', 'is.gpo.write': 'Could not write the Local Group Policy: {0}', 'is.gpo.refresh': 'Group Policy refresh failed: {0}',
    'is.gpo.differs': 'Group Policy value differs: {0} (now {1}) — a domain Group Policy may override it.',
    'ev.gpo.applied': 'Local Group Policy applied ({0} entries)',
    'sel.menu': 'Select…', 'sel.online': 'Select online only', 'sel.offline': 'Select offline only', 'sel.all': 'Select all', 'sel.none': 'Clear selection', 'sel.invert': 'Invert selection',
    'grp.count.title': '{0} online / {1} total', 'tree.expand': 'Expand', 'tree.collapse': 'Collapse',
    'toast.close': 'Dismiss notification', 'ask.cancel': 'Cancel', 'ask.discard': 'Discard changes', 'ask.full': 'Start full scan', 'ask.clean': 'Remove threats', 'ask.off': 'Turn off real-time protection',
    'ask.offline': 'Start offline scan', 'ask.restore': 'Restore quarantined items', 'ask.excl.remove': 'Remove exclusion', 'ask.unenroll': 'Unenroll agent ({0} PCs)', 'ask.forget': 'Remove from list ({0} PCs)',
    'ask.assign': 'Assign policy', 'ask.inherit': 'Follow group policy', 'ask.unassign': 'Remove policy', 'ask.move': 'Move to group', 'ask.grp.delete': 'Delete group', 'ask.pol.delete': 'Delete policy', 'ask.revoke': 'Revoke code',
    'act.more': 'More…', 'grp.legend': 'Numbers: online / total', 'tree.toggle': '{0} subgroups', 'pcs.filter.clear': 'Show all PCs',
    'auto.refresh': 'Auto refresh', 'auto.refresh.on': 'On — click to pause', 'auto.refresh.off': 'Off — click to resume',
    'lbl.ev.type': 'Event type', 'lbl.excl.kind': 'Exclusion {0} type', 'lbl.excl.value': 'Exclusion {0} value', 'lbl.excl.remove': 'Remove exclusion {0}',
    'lbl.excl.kind1': 'Exclusion type', 'lbl.excl.value1': 'Value to exclude', 'lbl.app': 'Allowed app {0}', 'lbl.app.remove': 'Remove allowed app {0}',
    'lbl.asr.id': 'Custom rule {0} GUID', 'lbl.asr.act': 'Custom rule {0} action', 'lbl.asr.remove': 'Remove custom rule {0}',
    'lbl.gpo.remove': 'Remove "{0}"', 'lbl.asr.rule': 'Rule', 'lbl.asr.action': 'Action', 'gpo.state': 'State',
    'pol.list.count': '{0} PCs', 'en.revoke.n': 'Revoke code {0}', 'set.save.all': 'Save all settings',
    'audit.setup': 'Initial password set', 'audit.login': 'Signed in', 'audit.login.failed': 'Sign-in failed', 'audit.password': 'Password changed', 'audit.password.reset': 'Password reset',
    'audit.command': 'Command', 'audit.assign': 'Policy assigned', 'audit.rename': 'Renamed', 'audit.unenroll': 'Agent unenrolled', 'audit.forget': 'Removed from list', 'audit.removed': 'Unenroll completed',
    'audit.policy.create': 'Policy created', 'audit.policy.update': 'Policy changed', 'audit.policy.delete': 'Policy deleted',
    'audit.group.create': 'Group created', 'audit.group.update': 'Group changed', 'audit.group.delete': 'Group deleted', 'audit.group.move': 'Moved to group',
    'audit.enroll': 'PC enrolled', 'audit.enroll.code': 'Enrollment code created', 'audit.enroll.rejected': 'Enrollment rejected', 'audit.enroll.revoke': 'Enrollment code revoked', 'audit.enroll.installer': 'Setup file downloaded',
    'en.setup.fw': 'Installing also adds Windows Firewall rules on that PC allowing the agent (outgoing connection to the server, LAN discovery replies).',
    'en.setup': 'Download setup file (includes code {0})', 'en.setup.help': 'An exe with the server address and enrollment code built in. Double-click it on the PC: it asks for administrator rights, then installs and enrolls. From deployment tools or scripts, run it as administrator with "--setup" (does not wait for a key).',
    'en.setup.warn': 'Anyone with this file can enroll PCs with this code. Limit its uses and lifetime, or use a code that requires approval.', 'img.setup': 'Download image setup file (includes code {0})',
    'audit.settings': 'Settings changed', 'audit.agent.upgrade': 'Agent update requested',
    'appr.title': 'Awaiting approval ({0})', 'appr.help': 'PCs enrolled with an "approval required" code. Until approved they get no commands, policies or updates and do not appear in the PC list. Check the name, IP and OS, then approve.',
    'appr.group': 'Group on approval', 'appr.group.keep': 'Keep the code\'s group', 'appr.approve': 'Approve selected', 'appr.reject': 'Reject selected',
    'appr.none': 'No PCs are awaiting approval.', 'appr.col.where': 'IP · group', 'appr.col.code': 'Code note', 'appr.col.when': 'Requested',
    'appr.machine': 'MachineGuid {0}…', 'appr.mac': 'MAC {0}', 'd.mac': 'MAC address', 'appr.into': '→ {0}', 'appr.approved': '{0} PC(s) approved.', 'appr.rejected': '{0} PC(s) rejected.',
    'appr.reject.confirm': 'Reject enrollment of {0} PC(s)?\nThey are removed from the list and the server rejects their agents. Run PolicyDrop.Agent.exe --uninstall on those PCs.',
    'ask.reject': 'Reject enrollment ({0} PCs)', 'pcs.approvals': '{0} PC(s) are awaiting approval.', 'pcs.approvals.go': 'Show approvals',
    'en.h720': '30 days', 'en.h0': 'Until revoked', 'en.group': 'Group', 'en.approval': 'Require approval (recommended for images)',
    'en.approval.help': 'PCs enrolled with this code appear under "Awaiting approval" and are managed only after you approve them. A leaked code cannot add unknown PCs.',
    'en.tag.approval': 'Approval', 'en.tag.group': 'Group: {0}', 'en.one': 'Install one PC',
    'en.addr': 'Server address for agents', 'en.addr.auto': 'Automatic (find on the LAN)', 'en.addr.help': 'Pick an address the PC can reach. The server firewall allows the same subnet only, so VPN addresses (such as 100.x) usually do not work. Setup files and commands use this address.',
    'img.title': 'Deploy with an image', 'img.step1': 'Create a code with "Until revoked" and "Require approval". You can also pick the group.',
    'img.step2': 'On the PC you capture the image from, run the command below as the last step (right before sysprep). This PC does not enroll.',
    'img.step3': 'Deploy the image. Each PC requests enrollment on first start under its new computer name.',
    'img.step4': 'Check the name and IP under "Awaiting approval" above and approve.',
    'img.nocode': 'No image code yet. Create one above with "Until revoked" and "Require approval".',
    'img.noapproval': 'This code enrolls without approval. A code baked into an image is safer with approval required.',
    'img.warn': 'Do not capture an image from a PC whose agent is already enrolled (clones would share its keys). Run PolicyDrop.Agent.exe --uninstall first, then install with --image. Cloned PCs need different computer names.',
    'audit.enroll.approve': 'Enrollment approved', 'audit.enroll.reject': 'Enrollment rejected',
  },
};

// ASR 규칙 (Microsoft 문서의 GUID)
const ASR_RULES = [
  ['56a863a9-875e-4185-98a7-b882c64b5ce5', '악용된 취약한 서명 드라이버 차단', 'Block abuse of exploited vulnerable signed drivers'],
  ['7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c', 'Adobe Reader의 자식 프로세스 생성 차단', 'Block Adobe Reader from creating child processes'],
  ['d4f940ab-401b-4efc-aadc-ad5f3c50688a', 'Office 앱의 자식 프로세스 생성 차단', 'Block all Office applications from creating child processes'],
  ['9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', 'LSASS에서 자격 증명 훔치기 차단', 'Block credential stealing from LSASS'],
  ['be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', '메일·웹메일의 실행 파일 차단', 'Block executable content from email client and webmail'],
  ['01443614-cd74-433a-b99e-2ecdc07bfc25', '흔하지 않거나 새롭거나 신뢰 목록에 없는 실행 파일 차단', 'Block executables unless they meet a prevalence, age, or trusted list criterion'],
  ['5beb7efe-fd9a-4556-801d-275e5ffc04cc', '난독화된 스크립트 실행 차단', 'Block execution of potentially obfuscated scripts'],
  ['d3e037e1-3eb8-44c8-a917-57927947596d', 'JavaScript·VBScript가 내려받은 실행 파일 실행 차단', 'Block JavaScript or VBScript from launching downloaded executable content'],
  ['3b576869-a4ec-4529-8536-b80a7769e899', 'Office 앱의 실행 파일 만들기 차단', 'Block Office applications from creating executable content'],
  ['75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84', 'Office 앱의 다른 프로세스 코드 삽입 차단', 'Block Office applications from injecting code into other processes'],
  ['26190899-1602-49e8-8b27-eb1d0a1ce869', 'Office 통신 앱의 자식 프로세스 생성 차단', 'Block Office communication application from creating child processes'],
  ['e6db77e5-3df2-4cf1-b95a-636979351e5b', 'WMI 이벤트 구독을 통한 지속성 차단', 'Block persistence through WMI event subscription'],
  ['d1e49aac-8f56-4280-b9ba-993a6d77406c', 'PsExec·WMI 명령에서 시작된 프로세스 차단', 'Block process creations originating from PSExec and WMI commands'],
  ['33ddedf1-c6e0-47cb-833e-de6133960387', '안전 모드로 다시 시작 차단', 'Block rebooting machine in Safe Mode'],
  ['b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', 'USB에서 실행되는 신뢰할 수 없는·서명 없는 프로세스 차단', 'Block untrusted and unsigned processes that run from USB'],
  ['c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb', '복사되거나 위장한 시스템 도구 사용 차단', 'Block use of copied or impersonated system tools'],
  ['a8f5898e-1dc8-49a9-9878-85004b8a61e6', '서버의 웹 셸 생성 차단', 'Block webshell creation for servers'],
  ['92e97fa1-2edb-4476-bdd6-9dd0b4dddc7b', 'Office 매크로의 Win32 API 호출 차단', 'Block Win32 API calls from Office macros'],
  ['c1db55ab-c21a-4637-bb3f-a12568109d35', '랜섬웨어 고급 보호 사용', 'Use advanced protection against ransomware'],
];
function asrName(id) {
  const r = ASR_RULES.find(x => x[0] === id);
  return r ? (S.lang === 'ko' ? r[1] : r[2]) : id;
}
const ASR_MODES = [0, 2, 6, 1];
// USB로 퍼지는 바이러스 대비 권장 규칙: USB의 서명 없는 실행 파일·스크립트, 복사한 시스템 도구(printui.exe 사이드로딩 등)
const PRESET_ASR = ['b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', 'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb'];
function modeText(v) { return v == null ? '—' : t('mode.' + v) !== 'mode.' + v ? t('mode.' + v) : String(v); }
function sevBadge(s) { return '<span class="badge ' + (s >= 4 ? 'bad' : s >= 2 ? 'warn' : '') + '">' + esc(t('sev.' + s) !== 'sev.' + s ? t('sev.' + s) : s) + '</span>'; }
function tstText(s) { return t('tst.' + s) !== 'tst.' + s ? t('tst.' + s) : t('tst.other', s); }
function resText(r) { return String(r || '').replace(/^[a-z]+:_/i, ''); }
function activeThreats(s) { return ((s && s.Threats) || []).filter(x => x.Active).length; }
// 끝 공백을 눈에 보이게 (C:\Windows \System32 → C:\Windows␣\System32)
function showSpaces(v) { return String(v == null ? '' : v).replace(/[ .](?=\\|$)/g, m => m === ' ' ? '␣' : m); }
// 상태의 의심 제외 "Kind|값|이유" → 이유 (없으면 null)
function riskOf(s, kind, value) {
  const hit = ((s && s.RiskyExcl) || []).map(x => { const i = x.indexOf('|'), j = x.lastIndexOf('|'); return [x.substring(0, i), x.substring(i + 1, j), x.substring(j + 1)]; })
    .find(r => r[0] === kind && r[1] === value);
  return hit ? hit[2] : null;
}

function loadPref(key, def) {
  try { const v = JSON.parse(localStorage.getItem(key)); return v == null ? def : v; } catch (e) { return def; }
}

function pickLang() {
  try { const s = localStorage.getItem('pd.lang'); if (s === 'ko' || s === 'en') return s; } catch (e) { }
  return (navigator.language || '').toLowerCase().startsWith('ko') ? 'ko' : 'en';
}

const S = {
  lang: pickLang(),
  csrf: null, tab: 'pcs', session: null,
  ov: null, selected: new Set(), pcPol: '', pcGroup: '',
  autoRefresh: loadPref('pd.autoRefresh', true), timerFn: null, apprSel: new Set(), approvals: [], pendingApprovals: 0,
  pcSort: loadPref('pd.pcSort', { key: 'name', dir: 1 }), treeClosed: new Set(loadPref('pd.treeClosed', [])),
  detailId: null, detail: null,
  policies: [], editId: null, edit: null, editDirty: false, editAsrCustom: [],
  timer: null,
};

function t(key, ...args) {
  let s = (L[S.lang] && L[S.lang][key]) || L.en[key] || key;
  args.forEach((a, i) => { s = s.split('{' + i + '}').join(a == null ? '' : String(a)); });
  return s;
}

function esc(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

const $ = (sel, root) => (root || document).querySelector(sel);
const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

// ===== 시각 =====
function pad(n) { return n < 10 ? '0' + n : '' + n; }
function fmtTime(ms) {
  if (!ms) return '—';
  const d = new Date(ms), now = new Date();
  const hm = pad(d.getHours()) + ':' + pad(d.getMinutes());
  if (d.toDateString() === now.toDateString()) return hm;
  if (d.getFullYear() === now.getFullYear()) return pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + hm;
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + hm;
}
function fmtFull(ms) {
  if (!ms) return '—';
  const d = new Date(ms);
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
}
function ago(ms, now) {
  const s = Math.max(0, Math.round(((now || Date.now()) - ms) / 1000));
  let v;
  if (S.lang === 'ko') v = s < 60 ? s + '초' : s < 3600 ? Math.floor(s / 60) + '분' : s < 86400 ? Math.floor(s / 3600) + '시간' : Math.floor(s / 86400) + '일';
  else v = s < 60 ? s + 's' : s < 3600 ? Math.floor(s / 60) + 'm' : s < 86400 ? Math.floor(s / 3600) + 'h' : Math.floor(s / 86400) + 'd';
  return t('seen', v);
}
function durLabel(min) {
  min = +min;
  if (!min) return t('dur.0');
  if (t('dur.' + min) !== 'dur.' + min) return t('dur.' + min);
  return S.lang === 'ko' ? min + '분' : min + ' min';
}
function minutesToHm(m) { return pad(Math.floor(m / 60)) + ':' + pad(m % 60); }

// ===== API =====
class ApiError extends Error { constructor(code, status) { super(code); this.code = code; this.status = status; } }

async function api(path, body) {
  const opt = { method: body === undefined ? 'GET' : 'POST', headers: {}, credentials: 'same-origin', cache: 'no-store' };
  if (body !== undefined) {
    opt.headers['Content-Type'] = 'application/json';
    if (S.csrf) opt.headers['X-PD-CSRF'] = S.csrf;
    opt.body = JSON.stringify(body);
  }
  let r;
  try { r = await fetch('/api/ui/' + path, opt); } catch (e) { throw new ApiError('network', 0); }
  let j = null;
  try { j = await r.json(); } catch (e) { }
  if (r.status === 401 && path !== 'login') { S.csrf = null; stopTimer(); showLogin(); throw new ApiError('login', 401); }
  if (!r.ok) throw new ApiError((j && j.Error) || ('HTTP ' + r.status), r.status);
  return j;
}

function errMsg(e) {
  const code = e && e.code ? e.code : String(e);
  const k = 'err.' + code, k0 = 'err.' + code.split('|')[0];
  return t(k) !== k ? t(k) : t(k0) !== k0 ? t(k0) : t('err.generic', code);
}

// 알림: 오류는 닫을 때까지 남김 (놓치지 않게). 오류는 최대 3개까지 쌓음
function toast(msg, bad) {
  const box = $('#toasts');
  const el = document.createElement('div');
  el.className = 'toast' + (bad ? ' bad' : '');
  const span = document.createElement('span');
  span.textContent = msg;
  el.appendChild(span);
  if (bad) {
    const x = document.createElement('button');
    x.type = 'button';
    x.className = 'toast-x';
    x.setAttribute('aria-label', t('toast.close'));
    x.textContent = '✕';
    x.addEventListener('click', () => el.remove());
    el.appendChild(x);
    const old = $$('.toast.bad', box);
    if (old.length >= 3) old[0].remove();
  }
  box.appendChild(el);
  if (!bad) setTimeout(() => el.remove(), 3500);
}

// ===== 다시 그리기와 포커스 =====
// 요소를 다시 찾을 수 있는 선택자 (data-* 속성 또는 id)
function focusKey(n) {
  if (!n || n === document.body || !n.attributes) return null;
  const q = v => (window.CSS && CSS.escape ? CSS.escape(v) : String(v).replace(/["\\]/g, '\\$&'));
  const parts = Array.from(n.attributes).filter(x => x.name.indexOf('data-') === 0).map(x => '[' + x.name + '="' + q(x.value) + '"]');
  if (parts.length) return n.tagName.toLowerCase() + parts.join('');
  return n.id ? '#' + q(n.id) : null;
}
function restoreFocus(el, key) {
  let n = el && el.isConnected ? el : null;
  if (!n && key) { try { n = document.querySelector(key); } catch (e) { n = null; } }
  if (n && typeof n.focus === 'function') n.focus();
}
// 자동 새로 고침용: 내용이 같으면 건드리지 않고, 다르면 다시 그린 뒤 포커스를 같은 항목으로 되돌림
function renderKeep(el, html) {
  if (!el || el._html === html) return;
  const a = document.activeElement;
  const key = a && el.contains(a) ? focusKey(a) : null;
  el.innerHTML = html;
  el._html = html;
  if (key) restoreFocus(null, key);
}

// ===== 메뉴 (오른쪽 클릭·메뉴 버튼 공용) =====
//   items: [{ key, label, danger, indent }] 또는 { sep: true }. 고르면 onPick(key)
let menuState = null;
function closeMenu(refocus) {
  if (!menuState) return;
  const st = menuState;
  menuState = null;
  st.el.remove();
  if (st.opener) st.opener.setAttribute('aria-expanded', 'false');
  document.removeEventListener('pointerdown', menuOutside, true);
  window.removeEventListener('resize', closeMenuQuiet);
  window.removeEventListener('scroll', menuScroll, true);
  if (refocus) restoreFocus(st.returnTo, st.returnKey);
}
function closeMenuQuiet() { closeMenu(false); }
function menuScroll(e) { if (!menuState || !menuState.el.contains(e.target)) closeMenu(false); }
function menuOutside(e) { if (!e.target.closest('.ctx-menu')) closeMenu(false); }

function openMenu(x, y, opener, items, onPick, label) {
  closeMenu(false);
  const returnTo = opener || document.activeElement;
  const m = document.createElement('div');
  m.className = 'ctx-menu';
  m.setAttribute('role', 'menu');
  if (label) m.setAttribute('aria-label', label);
  m.innerHTML = items.map((it, i) => it.sep ? '<div role="separator" class="ctx-sep"></div>' :
    '<button type="button" role="menuitem" tabindex="-1" data-mi="' + i + '"' + (it.danger ? ' class="danger"' : '') +
    (it.indent ? ' style="padding-left:' + (10 + it.indent * 14) + 'px"' : '') + '>' + esc(it.label) + '</button>').join('');
  document.body.appendChild(m);
  const r = m.getBoundingClientRect();
  m.style.left = Math.max(8, Math.min(x, window.innerWidth - r.width - 8)) + 'px';
  m.style.top = Math.max(8, Math.min(y, window.innerHeight - r.height - 8)) + 'px';
  menuState = { el: m, opener: opener, returnTo: returnTo, returnKey: focusKey(returnTo) };
  if (opener) opener.setAttribute('aria-expanded', 'true');
  const btns = $$('button', m);
  if (btns.length) btns[0].focus();
  m.addEventListener('click', e => {
    const b = e.target.closest('[data-mi]');
    if (!b) return;
    const it = items[+b.dataset.mi];
    closeMenu(true);
    onPick(it.key);
  });
  m.addEventListener('keydown', e => {
    const i = btns.indexOf(document.activeElement);
    if (e.key === 'ArrowDown') { e.preventDefault(); btns[(i + 1) % btns.length].focus(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); btns[(i - 1 + btns.length) % btns.length].focus(); }
    else if (e.key === 'Home') { e.preventDefault(); btns[0].focus(); }
    else if (e.key === 'End') { e.preventDefault(); btns[btns.length - 1].focus(); }
    else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); closeMenu(true); }
    else if (e.key === 'Tab') { e.preventDefault(); closeMenu(true); }
  });
  document.addEventListener('pointerdown', menuOutside, true);
  window.addEventListener('resize', closeMenuQuiet);
  window.addEventListener('scroll', menuScroll, true);
}
function openMenuAt(btn, items, onPick) {
  const r = btn.getBoundingClientRect();
  openMenu(r.left, r.bottom + 4, btn, items, onPick, btn.textContent.replace('…', '').trim());
}

// ===== 확인 창 =====
// 제목과 확인 버튼에 동작을 적음 ("실시간 보호 끄기"), 처음 포커스는 취소에. 끝나면 포커스를 원래 자리로
function ask(message, okLabel, danger) {
  return new Promise(resolve => {
    const opener = document.activeElement;
    const key = focusKey(opener);
    const dlg = document.createElement('dialog');
    dlg.className = 'ask';
    dlg.setAttribute('aria-labelledby', 'ask-title');
    dlg.innerHTML = '<form method="dialog"><h2 id="ask-title">' + esc(okLabel) + '</h2><div class="ask-body">' +
      String(message).split('\n').map(l => l.trim() ? '<p>' + esc(l) + '</p>' : '').join('') + '</div>' +
      '<div class="row end"><button type="submit" value="cancel">' + esc(t('ask.cancel')) + '</button>' +
      '<button type="submit" value="ok" class="' + (danger ? 'danger-solid' : 'primary') + '">' + esc(okLabel) + '</button></div></form>';
    document.body.appendChild(dlg);
    dlg.addEventListener('close', () => {
      const ok = dlg.returnValue === 'ok';
      dlg.remove();
      restoreFocus(opener, key);
      resolve(ok);
    });
    dlg.showModal();
    $('button[value="cancel"]', dlg).focus();
  });
}

async function guarded(fn) {
  try { return await fn(); } catch (e) { if (e.code !== 'login') toast(errMsg(e), true); }
}

// ===== 결과 문구 =====
function codeText(s, prefix) {
  if (!s) return '';
  const p = String(s).split('|');
  const k = prefix + p[0];
  return t(k) !== k ? t(k, ...p.slice(1)) : s;
}
function errorText(s) { return codeText(s, 'e.'); }
function infoText(s) {
  if (!s) return '';
  if (s === 'quick' || s === 'full' || s === 'custom') return t('scan.' + s);
  return codeText(s, 'i.');
}
function issueText(s) {
  const p = String(s).split('|');
  switch (p[0]) {
    case 'excl.fail': return t('is.excl.fail', t('kind.' + p[1]), p[2], errorText(p.slice(3).join('|')));
    case 'locked': return t('is.locked', t('pref.' + p[1]), p[2]);
    case 'pref.nochange': return t('is.pref.nochange', t('pref.' + p[1]));
    case 'pref.fail': return t('is.pref.fail', t('pref.' + p[1]), p.slice(2).join('|'));
    case 'asr.locked': return t('is.asr.locked', asrName(p[1]), p[2]);
    case 'asr.fail': return t('is.asr.fail', asrName(p[1]), p.slice(2).join('|'));
    case 'asr.nochange': return t('is.asr.nochange', asrName(p[1]));
    case 'def.off.asr': return t('is.def.off.asr', p.slice(1).join('|') || '—');
    case 'cfa.fail': return t('is.cfa.fail', p[1], p.slice(2).join('|'));
    case 'guard.fail': return t('is.guard.fail', t('kind.' + p[1]), showSpaces(p[2]), p.slice(3).join('|'));
    default: return codeText(s, 'is.');
  }
}
function byText(b) { return b ? t('by.' + b) : ''; }
function auditText(a) { const k = 'audit.' + a; return t(k) !== k ? t(k) : a; }

function scopeOf(v) {
  const i = v.indexOf('\\:{');
  if (i < 0) return { base: v, scope: 'all' };
  const ctx = v.substring(i);
  return { base: v.substring(0, i) || v, scope: ctx === '\\:{ScanTrigger:OnAccess}' ? 'rt' : 'cond', ctx: ctx };
}
function exclLabel(kind, v) {
  if (kind !== 'Paths') return showSpaces(v);
  const s = scopeOf(v);
  return showSpaces(s.base) + ' (' + t('scope.' + s.scope) + ')';
}

function eventText(e) {
  switch (e.Type) {
    case 'agent.start': return t('ev.agent.start', e.Value);
    case 'agent.error': return t('ev.agent.error', (e.Kind ? e.Kind + ': ' : '') + (e.Detail || ''));
    case 'rtp.off': return e.Detail != null && e.Detail !== '' ? t('ev.rtp.off.min', durLabel(e.Detail)) : t('ev.rtp.off');
    case 'excl.guard': return t('ev.excl.guard', t('kind.' + e.Kind), exclLabel(e.Kind, e.Value || '')) + (e.Detail ? ' — ' + t('risk.' + e.Detail) : '');
    case 'excl.add': case 'excl.remove':
      return t('ev.' + e.Type, t('kind.' + e.Kind), exclLabel(e.Kind, e.Value || '')) + (e.Type === 'excl.add' && e.Detail ? ' (' + t('ev.excl.timed', durLabel(e.Detail)) + ')' : '');
    case 'pref.set': return t('ev.pref.set', t('pref.' + e.Kind), prefValText(e.Kind, e.Value)) + (e.Detail === 'restore' ? ' (' + t('ev.restore') + ')' : '');
    case 'asr.set': return t('ev.asr.set', asrName(e.Kind), e.Value == null || e.Value === '' ? t('ev.asr.removed') : modeText(+e.Value)) + (e.Detail === 'restore' ? ' (' + t('ev.restore') + ')' : '');
    case 'cfa.app.add': case 'cfa.app.remove': return t('ev.' + e.Type, e.Value || '');
    case 'threat.clean': {
      if (e.Detail) return t('ev.threat.clean.fail', e.Detail);
      const p = String(e.Value || '').split('|');
      return t('ev.threat.clean', p[0], p[1]);
    }
    case 'gpo.applied': return t('ev.gpo.applied', e.Value || '0');
    case 'ss.set': return t('ev.ss.set', t('ss.' + (e.Kind || 'win')), e.Value === '1' ? t('prot.on') : e.Value === '0' ? t('prot.off') : t('ss.none'));
    case 'local.unlock': return t('ev.local.unlock', e.Value || '?', e.Detail || '30');
    case 'local.lock': return t('ev.local.lock', t('lk.' + (e.Detail || 'user')));
    case 'local.fail': return t('ev.local.fail', e.Value || '?', e.Detail || '1');
    case 'asr.block': case 'asr.audit': return t('ev.' + e.Type, asrName(e.Kind), e.Value || '—') + (e.Detail ? ' · ' + t('ev.net.proc', e.Detail) : '');
    case 'net.block': case 'net.audit': return t('ev.' + e.Type, e.Value || '—') + (e.Detail ? ' · ' + t('ev.net.proc', e.Detail) : '') + (e.Kind ? ' · ' + e.Kind : '');
    case 'usb.scan': return t('ev.usb.scan', e.Value || '');
    case 'agent.update': return t('ev.agent.update', e.Value || '', e.Detail || '');
    case 'agent.update.fail': return t('ev.agent.update.fail', e.Value || '', e.Detail || '');
    case 'threat.restore': return t('ev.threat.restore', (e.Value || '') + (e.Detail ? ' — ' + e.Detail : ''));
    case 'threat': return t('ev.threat', e.Value) + (e.Kind ? ' · ' + e.Kind : '') + (e.Detail ? ' — ' + e.Detail : '');
    case 'threat.action': return t('ev.threat.action', e.Value, e.Kind) + (e.Detail ? ' — ' + e.Detail : '');
    case 'scan.done': return t('ev.scan.done', t('scan.' + (e.Kind || 'other')));
    case 'scan.fail': return t('ev.scan.fail', t('scan.' + (e.Kind || 'other')), e.Detail || '');
    case 'sig.done': return e.Value && e.Value === e.Detail ? t('ev.sig.same', e.Value) : t('ev.sig.done', (e.Detail ? e.Detail + ' → ' : '') + (e.Value || ''));
    case 'sig.fail': return t('ev.sig.fail', e.Detail || '');
    case 'policy.applied': return t('ev.policy.applied', e.Value, e.Detail);
    case 'policy.issue': return t('ev.policy.issue', e.Value) + ' — ' + String(e.Detail || '').split('\n').map(issueText).join(' / ');
    case 'schedule.set': {
      const p = String(e.Value || '').split('|');
      return t('ev.schedule.set', t('day.' + p[0]) + ' ' + minutesToHm(+p[1] || 0) + ' · ' + t('stype.' + p[2]));
    }
    default: {
      const k = 'ev.' + e.Type;
      return t(k) !== k ? t(k) : e.Type + ' ' + (e.Value || '');
    }
  }
}
function prefValText(name, v) {
  if (v == null || v === '') return '—';
  if (name === 'ScanAvgCPULoadFactor') return v + '%';
  if (name === 'DisableRemovableDriveScanning') return t(+v ? 'prot.off' : 'prot.on');
  return modeText(+v);
}
function eventClass(e) {
  if (e.Type === 'threat' || e.Type === 'threat.action' || e.Type.endsWith('.fail') || e.Type === 'agent.error' || e.Type === 'policy.issue') return 'bad';
  if (e.Type === 'threat.clean' && e.Detail) return 'bad';
  if (e.Type === 'excl.guard') return 'bad';
  if (e.Type === 'agent.update.fail') return 'bad';
  if (e.Type === 'threat.restore' || e.Type === 'scan.offline' || e.Type === 'net.block' || e.Type === 'asr.block' || e.Type === 'local.fail') return 'warn';
  if (e.Type === 'rtp.off' || (e.By === 'external' && (e.Type.startsWith('excl.') || e.Type.startsWith('rtp.')))) return 'warn';
  return '';
}

function commandText(c) {
  switch (c.Type) {
    case 'rtp.off': return t('cmd.rtp.off', durLabel(c.Minutes));
    case 'excl.add': {
      const s = t('cmd.excl.add', t('kind.' + c.Kind) + ' ' + c.Value + (c.Kind === 'Paths' ? ' (' + t(c.RealtimeOnly ? 'scope.rt' : 'scope.all') + ')' : ''));
      return c.Minutes > 0 ? t('cmd.excl.timed', s, durLabel(c.Minutes)) : s;
    }
    case 'threat.restore': return t('cmd.threat.restore', c.Value || c.Path || '');
    case 'excl.remove': return t('cmd.excl.remove', t('kind.' + c.Kind) + ' ' + exclLabel(c.Kind, c.Value));
    case 'scan': return t('cmd.scan', t('scan.' + c.ScanType) + (c.ScanType === 'custom' ? ': ' + c.Path : ''));
    default: return t('cmd.' + c.Type);
  }
}
function stateBadge(st) {
  const cls = st === 'done' ? 'ok' : st === 'failed' ? 'bad' : st === 'expired' ? 'warn' : '';
  const tip = st === 'expired' ? ' title="' + esc(t('st.expired.help')) + '"' : '';
  return '<span class="badge ' + cls + '"' + tip + '>' + esc(t('st.' + st)) + '</span>';
}

// ===== 상태 표시 =====
function rtpCell(a, now) {
  const s = a.Status;
  if (!s) return '<span class="badge">' + esc(t('rtp.unknown')) + '</span>';
  let h;
  if (s.DefenderInactive) {
    const sub = [];
    if ((s.OtherAv || []).length) sub.push('<span class="small muted">' + esc(t('def.other', s.OtherAv.join(', '))) + '</span>');
    else if (s.DefenderMode) sub.push('<span class="small muted">' + esc(t('def.mode', s.DefenderMode)) + '</span>');
    return '<div class="stack"><span class="badge">' + esc(t('def.off')) + '</span>' + sub.join('') + '</div>';
  }
  if (s.Rtp === 'on') h = '<span class="badge ok"><span class="dot ok"></span>' + esc(t('rtp.on')) + '</span>';
  else if (s.Rtp === 'off') {
    let extra = '';
    if (s.TimedOffUntil) extra = ' — ' + t('rtp.until', fmtTime(s.TimedOffUntil));
    else if (s.OffIndefinite) extra = ' — ' + t('rtp.indef');
    h = '<span class="badge bad"><span class="dot bad"></span>' + esc(t('rtp.off') + extra) + '</span>';
  } else h = '<span class="badge">' + esc(t('rtp.unknown')) + '</span>';
  const sub = [];
  if (s.Tamper) sub.push('<span class="small muted">' + esc(t('tamper.on')) + '</span>');
  if (s.RtpPolicy) sub.push('<span class="small muted">' + esc(t('rtp.locked', t('rtp.' + s.RtpPolicy))) + '</span>');
  return '<div class="stack">' + h + sub.join('') + '</div>';
}
function sigAge(s) {
  if (s.SigAgeDays != null) return s.SigAgeDays === 0 ? t('sig.today') : t('sig.age', s.SigAgeDays);
  return s.SigUpdated ? fmtTime(s.SigUpdated) : t('never');
}
function sigCell(a) {
  const s = a.Status;
  if (!s || !s.SigVersion) return '<span class="muted">—</span>';
  const cls = s.SigAgeDays >= 3 ? 'warn' : '';
  return '<div class="stack"><span class="mono">' + esc(s.SigVersion) + '</span><span class="badge ' + cls + '">' + esc(sigAge(s)) + '</span></div>';
}
function scanCell(a) {
  const s = a.Status;
  if (!s) return '<span class="muted">—</span>';
  const q = s.QuickScanEnd, f = s.FullScanEnd;
  return '<div class="stack small"><span>' + esc(t('scan.quick')) + ': ' + esc(q ? fmtTime(q) : t('never')) + '</span><span class="muted">' + esc(t('scan.full')) + ': ' + esc(f ? fmtTime(f) : t('never')) + '</span></div>';
}
// link = 정책 이름을 눌러 정책 편집으로 (PC 표)
function policyCell(a, link) {
  if (!a.PolicyId) return '<span class="muted">' + esc(t('pol.none')) + (a.DirectPolicyId === '-' ? ' (' + esc(t('pol.src.pc')) + ')' : '') + '</span>';
  let b;
  const s = a.Status;
  if (!a.PolicySynced) b = '<span class="badge">' + esc(t('pol.sync')) + '</span>';
  else if (!s || s.PolicyCompliant == null) b = '<span class="badge">' + esc(t('pol.wait')) + '</span>';
  else if (s.PolicyCompliant) b = '<span class="badge ok">' + esc(t('pol.ok')) + '</span>';
  else if ((s.PolicyIssues || []).length && s.PolicyIssues.every(i => String(i).startsWith('def.off.'))) b = '<span class="badge" title="' + esc(t('pol.defoff.help')) + '">' + esc(t('pol.defoff')) + '</span>';
  else b = '<span class="badge warn" title="' + esc((s.PolicyIssues || []).map(issueText).join('\n')) + '">' + esc(t('pol.issue', (s.PolicyIssues || []).length)) + '</span>';
  const name = link
    ? '<button type="button" class="linkish" data-pol-open="' + esc(a.PolicyId) + '" data-for="' + esc(a.Id) + '" title="' + esc(t('pcs.pol.edit')) + '">' + esc(a.PolicyName) + '</button>'
    : '<span>' + esc(a.PolicyName) + '</span>';
  const strict = a.Status && a.Status.PolicyStrict ? '<span class="small muted">' + esc(t('pcs.pol.strict')) + '</span>' : '';
  if (a.PolicyNeedsAgent) {
    if (a.UpdateOnConnect) b += '<span class="small muted" title="' + esc(t('pol.needagent.help')) + '">' + esc(t('pol.needagent.next', a.UpdateVersion)) + '</span>';
    else if (!a.Online) b += '<span class="small muted" title="' + esc(t('pol.needagent.help')) + '">' + esc(t('pol.needagent.off', a.PolicyNeedsAgent)) + '</span>';
    else b += '<span class="badge warn" title="' + esc(t('pol.needagent.help')) + '">' + esc(t('pol.needagent', a.PolicyNeedsAgent)) + '</span>';
  }
  const src = '<span class="small muted">' + esc(a.PolicyFrom === 'group' ? t('pol.src.group', a.PolicyFromGroup) : t('pol.src.pc')) + '</span>';
  return '<div class="stack">' + name + b + src + strict + '</div>';
}
function workCell(a, pending) {
  const out = [];
  const st = a.Status || {};
  if ((st.Iocs || []).length) out.push('<span class="badge bad">' + esc(t('ioc.badge')) + '</span>');
  if ((st.RiskyExcl || []).length) out.push('<span class="badge bad">' + esc(t('risk.badge', st.RiskyExcl.length)) + '</span>');
  if (a.UpdateRequested) out.push('<span class="badge warn">' + esc(t('upd.pending')) + '</span>');
  else if (a.UpdateAvailable) out.push('<span class="small muted">' + esc(t('upd.avail')) + '</span>');
  const nThreat = activeThreats(a.Status);
  if (nThreat) out.push('<span class="badge bad">' + esc(t('d.threats.active', nThreat)) + '</span>');
  if (a.Status && a.Status.Busy) out.push('<span class="badge warn">' + esc(t('busy.' + a.Status.Busy)) + '</span>');
  const p = pending[a.Id];
  if (p && p.length) out.push('<span class="small muted">' + esc(t('pending', p.length)) + '</span>');
  return out.length ? '<div class="stack">' + out.join('') + '</div>' : '';
}
function connCell(a, now) {
  return '<div class="stack"><span class="badge ' + (a.Online ? 'ok' : '') + '"><span class="dot ' + (a.Online ? 'ok' : '') + '"></span>' + esc(t(a.Online ? 'online' : 'offline')) + '</span>' +
    (a.Online ? '' : '<span class="small muted">' + esc(ago(a.LastSeen, now)) + '</span>') +
    (a.AgentVersion ? '<span class="small muted">' + esc(t(a.Online ? 'ver.now' : 'ver.last', a.AgentVersion)) + '</span>' : '') + '</div>';
}

// ===== 화면 뼈대 =====
const TABS = ['pcs', 'policies', 'events', 'enroll', 'settings'];

function renderChrome() {
  document.documentElement.lang = S.lang;
  $('#lang').value = S.lang;
  $('#logout').textContent = t('logout');
  renderAutoRefresh();
  $('#tabs').innerHTML = TABS.map(k => '<button type="button" data-tab="' + k + '"' + (S.tab === k ? ' aria-current="page"' : '') + '>' + esc(t('tab.' + k)) + '</button>').join('');
  updateEnrollBadge(S.pendingApprovals);
}

function stopTimer() { if (S.timer) { clearInterval(S.timer); S.timer = null; } }

// 자동 새로 고침. 머리글의 버튼으로 끄면 지금 화면의 타이머만 멈추고, 켜면 다시 시작
function startTimer(fn, ms) {
  stopTimer();
  S.timerFn = [fn, ms];
  if (S.autoRefresh) S.timer = setInterval(fn, ms);
}
function renderAutoRefresh() {
  const b = $('#auto-refresh');
  if (!b) return;
  b.textContent = t('auto.refresh');
  b.setAttribute('aria-pressed', String(S.autoRefresh));
  b.title = t(S.autoRefresh ? 'auto.refresh.on' : 'auto.refresh.off');
}
function toggleAutoRefresh() {
  S.autoRefresh = !S.autoRefresh;
  try { localStorage.setItem('pd.autoRefresh', JSON.stringify(S.autoRefresh)); } catch (x) { }
  stopTimer();
  if (S.autoRefresh && S.timerFn) { S.timerFn[0](); S.timer = setInterval(S.timerFn[0], S.timerFn[1]); }
  renderAutoRefresh();
}

async function setTab(tab) {
  if (S.tab === 'policies' && tab !== 'policies' && S.editDirty && !(await ask(t('pol.discard'), t('ask.discard'), true))) return;
  S.tab = tab;
  S.editDirty = false;
  try { history.replaceState(null, '', '#' + tab); } catch (e) { }
  renderChrome();
  stopTimer();
  S.timerFn = null;
  closeDrawer(true);
  closeMenu(false);
  ({ pcs: showPcs, policies: showPolicies, events: showEvents, enroll: showEnroll, settings: showSettings })[tab]();
}

// ===== 로그인 =====
async function boot() {
  $('#lang').addEventListener('change', e => {
    S.lang = e.target.value;
    try { localStorage.setItem('pd.lang', S.lang); } catch (x) { }
    if (S.csrf) setTab(S.tab); else showLogin();
  });
  $('#logout').addEventListener('click', async () => {
    await guarded(() => api('logout', {}));
    S.csrf = null; stopTimer(); closeDrawer(true); showLogin();
  });
  $('#tabs').addEventListener('click', e => { const b = e.target.closest('[data-tab]'); if (b) setTab(b.dataset.tab); });
  $('#auto-refresh').addEventListener('click', toggleAutoRefresh);
  // 저장하지 않은 정책 변경이 새로 고침·창 닫기로 사라지지 않게
  window.addEventListener('beforeunload', e => { if (S.editDirty) { e.preventDefault(); e.returnValue = ''; } });
  // 서랍은 Esc로 닫음 (확인 창·메뉴 안의 Esc는 그쪽이 처리)
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && !$('#drawer').hidden && !e.target.closest('dialog, .ctx-menu')) closeDrawer(); });

  let s;
  try { s = await api('session'); } catch (e) { $('#main').innerHTML = '<p class="error">' + esc(errMsg(e)) + '</p>'; return; }
  S.session = s;
  $('#ver').textContent = s.Version ? 'v' + s.Version : '';
  const h = (location.hash || '').replace('#', '');
  if (TABS.indexOf(h) >= 0) S.tab = h;
  if (s.LoggedIn) { S.csrf = s.Csrf; $('#top').hidden = false; setTab(S.tab); }
  else showLogin();
}

function showLogin() {
  $('#top').hidden = true;
  const s = S.session || {};
  const port = location.port || '80';
  let inner;
  if (s.Setup && !s.SetupAllowed) inner = '<h1>' + esc(t('setup.title')) + '</h1><p>' + esc(t('setup.remote', port)) + '</p>';
  else if (s.Setup) inner =
    '<h1>' + esc(t('setup.title')) + '</h1><p class="muted">' + esc(t('setup.desc')) + '</p>' +
    '<form id="f-login"><label class="field"><span>' + esc(t('login.pw')) + '</span><input type="password" id="pw1" autocomplete="new-password" required minlength="8"></label>' +
    '<label class="field"><span>' + esc(t('setup.pw2')) + '</span><input type="password" id="pw2" autocomplete="new-password" required minlength="8"></label>' +
    '<p class="error" id="login-err" role="alert"></p><button class="primary" type="submit">' + esc(t('setup.go')) + '</button></form>';
  else inner =
    '<h1>' + esc(t('login.title')) + '</h1><p class="muted">' + esc(s.Host || '') + '</p>' +
    '<form id="f-login"><label class="field"><span>' + esc(t('login.pw')) + '</span><input type="password" id="pw1" autocomplete="current-password" required autofocus></label>' +
    '<p class="error" id="login-err" role="alert"></p><div class="row"><button class="primary" type="submit">' + esc(t('login.go')) + '</button><span class="spacer"></span>' +
    '<select id="lang2" aria-label="Language"><option value="ko">한국어</option><option value="en">English</option></select></div></form>';
  $('#main').innerHTML = '<div class="login card"><div class="brand"><svg class="logo" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z"/></svg><span>PolicyDrop</span><span class="ver">' + esc(S.session && S.session.Version ? 'v' + S.session.Version : '') + '</span></div>' + inner + '</div>';
  const l2 = $('#lang2');
  if (l2) { l2.value = S.lang; l2.addEventListener('change', e => { $('#lang').value = e.target.value; $('#lang').dispatchEvent(new Event('change')); }); }
  const f = $('#f-login');
  if (!f) return;
  $('#pw1').focus();
  f.addEventListener('submit', async e => {
    e.preventDefault();
    const err = $('#login-err');
    err.textContent = '';
    $$('#f-login input').forEach(i => { i.removeAttribute('aria-invalid'); i.removeAttribute('aria-describedby'); });
    const fail = (msg, input) => {
      err.textContent = msg;
      input.setAttribute('aria-invalid', 'true');
      input.setAttribute('aria-describedby', 'login-err');
      input.focus();
      input.select();
    };
    const pw = $('#pw1').value;
    try {
      let r;
      if (s.Setup) {
        if (pw !== $('#pw2').value) { fail(t('setup.mismatch'), $('#pw2')); return; }
        r = await api('setup', { Password: pw });
      } else r = await api('login', { Password: pw });
      S.csrf = r.Csrf;
      S.session.Setup = false;
      $('#top').hidden = false;
      setTab(S.tab);
    } catch (x) { fail(errMsg(x), $('#pw1')); }
  });
}


// ===== PC 목록 =====
function showPcs() {
  $('#main').innerHTML =
    '<div class="row"><h1>' + esc(t('pcs.title')) + '</h1><span class="muted" id="pc-count"></span></div><p></p>' +
    '<div class="split pcs-split"><aside>' +
    '<div class="row"><h2 class="spacer">' + esc(t('grp.title')) + '</h2><button type="button" data-grp-new="root">' + esc(t('grp.new')) + '</button></div>' +
    '<p class="small muted tree-legend">' + esc(t('grp.legend')) + '</p>' +
    '<nav class="tree" id="pc-tree" aria-label="' + esc(t('grp.title')) + '"></nav>' +
    '<div id="grp-edit"></div></aside><div class="pcs-main">' +
    '<div id="pc-approvals"></div>' +
    '<div class="chips" id="pc-pol" role="group" aria-label="' + esc(t('col.policy')) + '"></div>' +
    '<div class="toolbar" id="pc-toolbar">' +
    '<button type="button" class="keep-on menu-btn" id="sel-menu-btn" data-menu="sel" aria-haspopup="menu" aria-expanded="false">' + esc(t('sel.menu')) + '</button>' +
    '<strong id="sel-count"></strong>' +
    '<button type="button" data-bulk="rtp.on">' + esc(t('act.on')) + '</button>' +
    menuBtn('off', t('act.off')) +
    '<button type="button" data-bulk="quick">' + esc(t('act.quick')) + '</button>' +
    '<button type="button" data-bulk="full">' + esc(t('act.full')) + '</button>' +
    '<button type="button" data-bulk="sigupdate">' + esc(t('act.sig')) + '</button>' +
    menuBtn('assign', t('act.assign')) + menuBtn('group', t('grp.move')) + menuBtn('more', t('act.more')) +
    '</div><div class="table-wrap" id="pc-table"><table><thead><tr id="pc-head">' + pcHead() +
    '</tr></thead><tbody id="pc-body"></tbody></table></div></div></div>';

  const tb = $('#pc-toolbar');
  tb.addEventListener('click', async e => {
    const mb = e.target.closest('[data-menu]');
    if (mb && mb.id !== 'sel-menu-btn') { openPcMenu(mb, mb.dataset.menu, () => Array.from(S.selected)); return; }
    const b = e.target.closest('[data-bulk]');
    if (!b) return;
    const ids = Array.from(S.selected);
    const k = b.dataset.bulk;
    if (k === 'rtp.on') sendCmd(ids, { Type: 'rtp.on' });
    else if (k === 'quick') sendCmd(ids, { Type: 'scan', ScanType: 'quick' });
    else if (k === 'full') { if (await ask(t('confirm.full', ids.length), t('ask.full'))) sendCmd(ids, { Type: 'scan', ScanType: 'full' }); }
    else sendCmd(ids, { Type: k });
  });
  // 그룹 나무: 고르기·새 그룹
  $('.pcs-split > aside').addEventListener('click', e => {
    const tg = e.target.closest('[data-tog]');
    if (tg) { toggleTree(tg.dataset.tog); return; }
    const n = e.target.closest('[data-grp]');
    if (n) { selectGroup(n.dataset.grp); return; }
    const c = e.target.closest('[data-grp-new]');
    if (c) newGroup(c.dataset.grpNew === 'root' ? '' : S.pcGroup);
  });
  $('#pc-head').addEventListener('change', e => {
    if (e.target.id !== 'sel-all' || !S.ov) return;
    S.selected = e.target.checked ? new Set(visibleAgents().map(a => a.Id)) : new Set();
    renderPcBody();
  });
  $('#pc-head').addEventListener('click', e => {
    const b = e.target.closest('[data-sort]');
    if (!b) return;
    const k = b.dataset.sort;
    S.pcSort = S.pcSort.key === k ? { key: k, dir: -S.pcSort.dir } : { key: k, dir: 1 };
    try { localStorage.setItem('pd.pcSort', JSON.stringify(S.pcSort)); } catch (x) { }
    renderKeep($('#pc-head'), pcHead());
    renderPcBody();
  });
  // 선택 메뉴: 오른쪽 클릭(키보드의 메뉴 키 포함) 또는 "선택…" 버튼
  $('#pc-table').addEventListener('contextmenu', e => {
    if (!S.ov || !S.ov.Agents.length) return;
    e.preventDefault();
    let x = e.clientX, y = e.clientY;
    if (!x && !y && document.activeElement) { const r = document.activeElement.getBoundingClientRect(); x = r.left; y = r.bottom + 4; }
    openSelMenu(x, y, null);
  });
  $('#sel-menu-btn').addEventListener('click', e => {
    const r = e.currentTarget.getBoundingClientRect();
    openSelMenu(r.left, r.bottom + 4, e.currentTarget);
  });
  $('#pc-approvals').addEventListener('click', e => { if (e.target.closest('[data-goto-enroll]')) setTab('enroll'); });
  // 거른 결과가 비었을 때 "모든 PC 보기"
  $('#pc-body').addEventListener('click', e => {
    if (!e.target.closest('[data-clear-filter]')) return;
    S.pcGroup = ''; S.pcPol = '';
    renderGroupEditor();
    renderPcBody();
    const all = $('#pc-tree [data-grp=""]');
    if (all) all.focus();
  });
  $('#pc-pol').addEventListener('click', e => {
    const b = e.target.closest('[data-polf]');
    if (!b) return;
    S.pcPol = b.dataset.polf;
    // 거른 뒤 보이지 않는 PC는 선택에서 뺌 (보이지 않는 PC에 명령이 가지 않게)
    const vis = new Set(visibleAgents().map(a => a.Id));
    S.selected.forEach(id => { if (!vis.has(id)) S.selected.delete(id); });
    renderPcBody();
  });
  $('#pc-body').addEventListener('change', e => {
    const c = e.target.closest('[data-sel]');
    if (!c) return;
    if (c.checked) S.selected.add(c.dataset.sel); else S.selected.delete(c.dataset.sel);
    renderPcBody();
  });
  $('#pc-body').addEventListener('click', e => {
    const p = e.target.closest('[data-pol-open]');
    if (p) { S.editId = p.dataset.polOpen; setTab('policies'); return; }
    const b = e.target.closest('[data-open]');
    if (b) openDrawer(b.dataset.open);
  });

  refreshPcs().then(() => renderGroupEditor());
  startTimer(refreshPcs, 3000);
}

function menuBtn(kind, label) {
  return '<button type="button" class="menu-btn" data-menu="' + kind + '" aria-haspopup="menu" aria-expanded="false">' + esc(label) + '</button>';
}

// 일괄 작업 막대와 PC 자세히가 함께 쓰는 메뉴. ids()는 고를 때의 대상 PC
function openPcMenu(btn, kind, ids) {
  let items;
  if (kind === 'off') items = [30, 60, 120, 240, 0].map(m => ({ key: String(m), label: durLabel(m) }));
  else if (kind === 'assign') items = [{ key: '~', label: t('act.assign.inherit') }, { key: '-', label: t('act.assign.none') }]
    .concat(((S.ov && S.ov.Policies) || []).map(p => ({ key: p.Id, label: p.Name })));
  else if (kind === 'group') items = [{ key: '~', label: t('grp.none') }].concat(groupTree().map(x => ({ key: x.g.Id, label: x.g.Name, indent: x.d })));
  else if (kind === 'more') items = [{ key: 'clean', label: t('act.clean') }, { key: 'upgrade', label: t('act.upgrade') }, { key: 'refresh', label: t('act.refresh') },
    { sep: true }, { key: 'unenroll', label: t('d.unenroll'), danger: true }, { key: 'forget', label: t('d.forget'), danger: true }];
  else return;
  openMenu(0, 0, btn, items, async k => {
    const list = ids();
    if (!list.length) return;
    if (kind === 'off') { if (await confirmOff(list.length, +k)) sendCmd(list, { Type: 'rtp.off', Minutes: +k }); }
    else if (kind === 'assign') assignPolicy(list, k);
    else if (kind === 'group') { await moveToGroup(list, k === '~' ? '' : k); if (S.detailId) refreshDetail(); }
    else if (k === 'clean') { if (await ask(t('confirm.clean', list.length), t('ask.clean'))) sendCmd(list, { Type: 'threat.clean' }); }
    else if (k === 'upgrade') { if (await ask(t('confirm.upgrade', list.length), t('act.upgrade'))) upgradeAgents(list); }
    else if (k === 'refresh') sendCmd(list, { Type: 'refresh' });
    else if (k === 'unenroll' || k === 'forget') removePcs(list, k);
  }, btn.textContent.replace('…', '').trim());
  // 버튼 바로 아래에
  const r = btn.getBoundingClientRect(), m = menuState && menuState.el;
  if (m) {
    const mr = m.getBoundingClientRect();
    m.style.left = Math.max(8, Math.min(r.left, window.innerWidth - mr.width - 8)) + 'px';
    m.style.top = Math.max(8, Math.min(r.bottom + 4, window.innerHeight - mr.height - 8)) + 'px';
  }
}

function confirmOff(n, min) {
  return ask(min ? t('confirm.off', n, durLabel(min)) : t('confirm.off.0', n), t('ask.off'), true);
}

async function refreshPcs() {
  try { S.ov = await api('overview'); } catch (e) { if (e.code !== 'login') $('#pc-count').textContent = errMsg(e); return; }
  const ids = new Set(S.ov.Agents.map(a => a.Id));
  S.selected.forEach(id => { if (!ids.has(id)) S.selected.delete(id); });
  renderPcBody();
  if (S.detailId) refreshDetail();
}


// ----- 그룹 -----
function groupsList() { return (S.ov && S.ov.Groups) || []; }
function groupById(id) { return groupsList().find(g => g.Id === id); }

// 나무 순서(위 그룹 → 그 아래, 이름순)로 펼친 목록 [{ g, d }]
function groupTree() {
  const kids = {};
  groupsList().forEach(g => { const k = g.ParentId || ''; (kids[k] = kids[k] || []).push(g); });
  Object.keys(kids).forEach(k => kids[k].sort((a, b) => a.Name.localeCompare(b.Name, S.lang)));
  const out = [];
  const walk = (pid, d) => (kids[pid] || []).forEach(g => { out.push({ g: g, d: d }); walk(g.Id, d + 1); });
  walk('', 0);
  return out;
}
function groupSubtree(id) {
  const ids = new Set([id]);
  let grew = true;
  while (grew) { grew = false; groupsList().forEach(g => { if (g.ParentId && ids.has(g.ParentId) && !ids.has(g.Id)) { ids.add(g.Id); grew = true; } }); }
  return ids;
}
function groupPath(id) {
  const names = [];
  for (let g = groupById(id), i = 0; g && i < 64; g = groupById(g.ParentId), i++) names.unshift(g.Name);
  return names.join(' / ');
}
function groupOptions(placeholder, excludeIds) {
  return (placeholder != null ? '<option value="">' + esc(placeholder) + '</option>' : '') +
    groupTree().filter(x => !excludeIds || !excludeIds.has(x.g.Id))
      .map(x => '<option value="' + esc(x.g.Id) + '">' + '  '.repeat(x.d) + esc(x.g.Name) + '</option>').join('');
}

// 그룹 거르기: '' = 전체, '~' = 미분류, 그 밖 = 그 그룹과 하위 그룹
function inGroupScope(a) {
  const g = S.pcGroup || '';
  if (!g) return true;
  if (g === '~') return !a.GroupId;
  return !!a.GroupId && groupSubtree(g).has(a.GroupId);
}

// 정책 거르기: '' = 모두, '-' = 정책 없음, 그 밖 = 정책 ID
function visibleAgents() {
  const list = ((S.ov && S.ov.Agents) || []).filter(inGroupScope);
  const f = S.pcPol || '';
  if (!f) return list;
  return list.filter(a => f === '-' ? !a.PolicyId : a.PolicyId === f);
}

function renderGroupTree() {
  const el = $('#pc-tree');
  if (!el) return;
  if (S.pcGroup && S.pcGroup !== '~' && !groupById(S.pcGroup)) { S.pcGroup = ''; renderGroupEditor(); }
  const agents = S.ov.Agents;
  const pols = {};
  (S.ov.Policies || []).forEach(p => { pols[p.Id] = p.Name; });
  const hasKids = {};
  groupsList().forEach(g => { if (g.ParentId) hasKids[g.ParentId] = true; });
  // 고른 그룹이 보이도록 위 그룹은 펼침
  for (let g = groupById(S.pcGroup), i = 0; g && g.ParentId && i < 64; g = groupById(g.ParentId), i++) S.treeClosed.delete(g.ParentId);
  // 대수는 "온라인/전체" (위의 안내 문구와 버튼 이름으로도 전달 — 색에만 기대지 않음)
  const node = (id, label, list, d, polName, kids) => {
    const closed = S.treeClosed.has(id);
    const on = list.filter(a => a.Online).length;
    const tog = kids
      ? '<button type="button" class="ttog" data-tog="' + esc(id) + '" aria-expanded="' + !closed + '" aria-label="' + esc(t('tree.toggle', label)) + '">' + (closed ? '▸' : '▾') + '</button>'
      : '<span class="ttog-sp" aria-hidden="true"></span>';
    const tag = polName == null ? '' : ' <span class="tpol' + (polName === false ? ' none' : '') + '">' + esc(polName === false ? t('pol.none') : polName) + '</span>';
    const name = label + (polName ? ' (' + polName + ')' : polName === false ? ' (' + t('pol.none') + ')' : '') + ', ' + t('grp.count.title', on, list.length);
    return '<div class="tnode" style="padding-left:' + (d * 16) + 'px">' + tog +
      '<button type="button" class="tsel" data-grp="' + esc(id) + '"' + ((S.pcGroup || '') === id ? ' aria-current="true"' : '') + ' title="' + esc(label) + '" aria-label="' + esc(name) + '">' +
      '<span class="tname">' + esc(label) + tag + '</span><span class="n" aria-hidden="true"><span class="on">' + on + '</span>/' + list.length + '</span></button></div>';
  };
  const pol = g => g.PolicyId === '-' ? false : g.PolicyId ? (pols[g.PolicyId] || '?') : null;
  // 접힌 그룹의 하위 그룹은 건너뜀
  let skipBelow = -1;
  const rows = [];
  groupTree().forEach(x => {
    if (skipBelow >= 0 && x.d > skipBelow) return;
    skipBelow = -1;
    const sub = groupSubtree(x.g.Id);
    rows.push(node(x.g.Id, x.g.Name, agents.filter(a => a.GroupId && sub.has(a.GroupId)), x.d, pol(x.g), hasKids[x.g.Id]));
    if (hasKids[x.g.Id] && S.treeClosed.has(x.g.Id)) skipBelow = x.d;
  });
  renderKeep(el, node('', t('pcs.pol.all'), agents, 0) + rows.join('') + node('~', t('grp.none'), agents.filter(a => !a.GroupId), 0));
}

function toggleTree(id) {
  if (S.treeClosed.has(id)) S.treeClosed.delete(id); else S.treeClosed.add(id);
  try { localStorage.setItem('pd.treeClosed', JSON.stringify(Array.from(S.treeClosed))); } catch (x) { }
  renderGroupTree();
}

// ----- PC 표 정렬 -----
const PC_COLS = [['name', 'col.name'], ['policy', 'col.policy'], ['conn', 'col.conn'], ['rtp', 'col.rtp'], ['sig', 'col.sig'], ['scan', 'col.scan'], ['work', 'col.work']];

function pcHead() {
  return '<th class="c"><input type="checkbox" id="sel-all" aria-label="' + esc(t('sel.all')) + '"></th>' + PC_COLS.map(c => {
    const on = S.pcSort.key === c[0];
    return '<th' + (on ? ' aria-sort="' + (S.pcSort.dir > 0 ? 'ascending' : 'descending') + '"' : '') + '><button type="button" class="th-sort" data-sort="' + c[0] + '">' +
      esc(t(c[1])) + '<span class="sort-ind" aria-hidden="true">' + (on ? (S.pcSort.dir > 0 ? '▲' : '▼') : '') + '</span></button></th>';
  }).join('');
}

// 오름차순 기준: 이름 가나다(숫자는 크기순), 정책 이름, 연결(온라인 먼저 → 최근 접속), 실시간 보호(꺼짐 먼저),
//   보호 업데이트(최신 먼저), 마지막 검사(최근 먼저), 진행(문제 많은 PC 먼저). 같으면 이름순
function sortAgents(list, pending) {
  const k = S.pcSort.key, d = S.pcSort.dir;
  const byName = (a, b) => (a.Name || '').localeCompare(b.Name || '', S.lang, { numeric: true, sensitivity: 'base' });
  const val = a => {
    const s = a.Status || {};
    switch (k) {
      case 'policy': return a.PolicyName || '￿';
      case 'conn': return a.Online ? -1e15 : -(a.LastSeen || 0);
      case 'rtp': return s.Rtp === 'off' ? 0 : s.Rtp === 'on' ? 2 : 1;
      case 'sig': return s.SigAgeDays != null ? s.SigAgeDays : 1e9;
      case 'scan': return -Math.max(s.QuickScanEnd || 0, s.FullScanEnd || 0);
      case 'work': return -((s.Iocs || []).length * 10000 + (s.RiskyExcl || []).length * 1000 + activeThreats(s) * 100 +
        (s.Busy ? 10 : 0) + ((pending[a.Id] || []).length) + (a.UpdateRequested ? 1 : 0));
      default: return 0;
    }
  };
  return list.slice().sort((a, b) => {
    if (k === 'name') return d * byName(a, b);
    const va = val(a), vb = val(b);
    const c = typeof va === 'string' ? va.localeCompare(vb, S.lang, { numeric: true, sensitivity: 'base' }) : va - vb;
    return c !== 0 ? d * c : byName(a, b);
  });
}

// ----- 선택 메뉴 (오른쪽 클릭·"선택…") — 보이는 PC(그룹·정책 거르기 적용)에만 -----
function applySelection(kind) {
  const vis = visibleAgents();
  if (kind === 'online') S.selected = new Set(vis.filter(a => a.Online).map(a => a.Id));
  else if (kind === 'offline') S.selected = new Set(vis.filter(a => !a.Online).map(a => a.Id));
  else if (kind === 'all') S.selected = new Set(vis.map(a => a.Id));
  else if (kind === 'none') S.selected = new Set();
  else if (kind === 'invert') S.selected = new Set(vis.filter(a => !S.selected.has(a.Id)).map(a => a.Id));
  renderPcBody();
}

function openSelMenu(x, y, opener) {
  const vis = visibleAgents();
  const on = vis.filter(a => a.Online).length;
  const items = [{ key: 'online', label: t('sel.online') + ' (' + on + ')' }, { key: 'offline', label: t('sel.offline') + ' (' + (vis.length - on) + ')' },
    { key: 'all', label: t('sel.all') + ' (' + vis.length + ')' }, { key: 'none', label: t('sel.none') }, { key: 'invert', label: t('sel.invert') }];
  openMenu(x, y, opener, items, applySelection, t('sel.menu').replace('…', ''));
}

function selectGroup(id) {
  S.pcGroup = id;
  const vis = new Set(visibleAgents().map(a => a.Id));
  S.selected.forEach(x => { if (!vis.has(x)) S.selected.delete(x); });
  renderGroupEditor();
  renderPcBody();
}

// 고른 그룹 편집 (3초 새로 고침 때는 다시 그리지 않음 — 입력 중인 값이 지워지지 않게)
function renderGroupEditor() {
  const box = $('#grp-edit');
  if (!box) return;
  const g = groupById(S.pcGroup);
  if (!g) { box.innerHTML = '<p class="small muted">' + esc(t('grp.help')) + '</p>'; return; }
  const pols = (S.ov && S.ov.Policies) || [];
  const inh = g.InheritedPolicyId ? (pols.find(p => p.Id === g.InheritedPolicyId) || {}).Name : null;
  const inhText = inh ? t('grp.inherit.from', inh, g.InheritedFrom) : t('grp.inherit.none');
  box.innerHTML = '<form class="card grp-form" id="grp-form"><h3>' + esc(groupPath(g.Id)) + '</h3>' +
    '<label class="field"><span>' + esc(t('grp.name')) + '</span><input type="text" id="g-name" maxlength="60" required value="' + esc(g.Name) + '"></label>' +
    '<label class="field"><span>' + esc(t('grp.parent')) + '</span><select id="g-parent">' + groupOptions(t('grp.top'), groupSubtree(g.Id)) + '</select></label>' +
    '<label class="field"><span>' + esc(t('col.policy')) + '</span><select id="g-pol">' +
    '<option value="">' + esc(t('grp.pol.inherit')) + ' (' + esc(inh || t('pol.none')) + ')</option>' +
    '<option value="-">' + esc(t('act.assign.none')) + '</option>' +
    pols.map(p => '<option value="' + esc(p.Id) + '">' + esc(p.Name) + '</option>').join('') + '</select></label>' +
    '<p class="small muted">' + esc(inhText) + ' ' + esc(t('grp.pol.help')) + '</p>' +
    '<div class="row"><button type="submit" class="primary">' + esc(t('pol.save')) + '</button>' +
    '<button type="button" data-grp-new="child">' + esc(t('grp.child')) + '</button><span class="spacer"></span>' +
    '<button type="button" class="danger" id="g-del">' + esc(t('pol.delete')) + '</button></div></form>';
  $('#g-parent').value = g.ParentId || '';
  $('#g-pol').value = g.PolicyId || '';
  $('#grp-form').addEventListener('submit', async e => {
    e.preventDefault();
    const name = $('#g-name').value.trim();
    if (!name) { toast(t('err.grp.name'), true); return; }
    await guarded(async () => {
      await api('group/save', { Id: g.Id, Name: name, ParentId: $('#g-parent').value, PolicyId: $('#g-pol').value });
      toast(t('saved'));
      await refreshPcs();
      renderGroupEditor();
    });
  });
  $('#g-del').addEventListener('click', async () => {
    if (!(await ask(t('grp.delete.confirm', groupPath(g.Id)), t('ask.grp.delete'), true))) return;
    await guarded(async () => {
      await api('group/delete', { Id: g.Id });
      S.pcGroup = g.ParentId || '';
      await refreshPcs();
      renderGroupEditor();
    });
  });
}

async function newGroup(parentId) {
  if (parentId === '~') parentId = '';
  const name = prompt(parentId ? t('grp.child.prompt', groupPath(parentId)) : t('grp.new.prompt'));
  if (name == null || !name.trim()) return;
  await guarded(async () => {
    const r = await api('group/save', { Name: name.trim(), ParentId: parentId || '', PolicyId: '' });
    await refreshPcs();
    selectGroup(r.Id);
  });
}

async function moveToGroup(ids, gid) {
  if (!ids.length) return;
  if (!(await ask(t('grp.move.confirm', ids.length, gid ? groupPath(gid) : t('grp.none')), t('ask.move')))) return;
  await guarded(async () => { await api('group/move', { AgentIds: ids, GroupId: gid }); toast(t('saved')); refreshPcs(); });
}

function renderPolicyChips() {
  const el = $('#pc-pol');
  if (!el) return;
  const agents = S.ov.Agents.filter(inGroupScope), pols = S.ov.Policies || [];
  if (S.pcPol && S.pcPol !== '-' && !pols.some(p => p.Id === S.pcPol)) S.pcPol = '';
  const chip = (id, label, n, cls) => '<button type="button" class="chip' + (cls ? ' ' + cls : '') + '" data-polf="' + esc(id) + '" aria-pressed="' + ((S.pcPol || '') === id) + '">' +
    esc(label) + ' <span class="n">' + n + '</span></button>';
  const none = agents.filter(a => !a.PolicyId).length;
  renderKeep(el, chip('', t('pcs.pol.all'), agents.length) +
    pols.map(p => chip(p.Id, p.Name, agents.filter(a => a.PolicyId === p.Id).length)).join('') +
    chip('-', t('pol.none'), none, none ? 'muted' : ''));
}

function renderPcBody() {
  const ov = S.ov;
  if (!ov || !$('#pc-body')) return;
  const now = ov.Now;
  const online = ov.Agents.filter(a => a.Online).length;
  $('#pc-count').textContent = t('pcs.count', ov.Agents.length, online);
  renderGroupTree();
  renderPolicyChips();
  updateEnrollBadge(ov.PendingApprovals);
  renderKeep($('#pc-approvals'), ov.PendingApprovals ? '<p class="note">' + esc(t('pcs.approvals', ov.PendingApprovals)) +
    ' <button type="button" data-goto-enroll>' + esc(t('pcs.approvals.go')) + '</button></p>' : '');
  const shown = visibleAgents();
  const n = S.selected.size;
  $('#sel-count').textContent = n ? t('pcs.sel', n) : t('pcs.selnone');
  $$('#pc-toolbar button:not(.keep-on), #pc-toolbar select').forEach(el => { el.disabled = n === 0; });
  const all = $('#sel-all');
  const nShownSel = shown.filter(a => S.selected.has(a.Id)).length;
  all.checked = nShownSel > 0 && nShownSel === shown.length;
  all.indeterminate = nShownSel > 0 && nShownSel < shown.length;

  const body = $('#pc-body');
  if (!ov.Agents.length) { renderKeep(body, '<tr><td colspan="8" class="empty">' + esc(t('pcs.empty')) + '</td></tr>'); return; }
  if (!shown.length) {
    renderKeep(body, '<tr><td colspan="8" class="empty"><p>' + esc(t(S.pcPol ? 'pcs.pol.empty' : 'grp.empty')) + '</p>' +
      '<button type="button" data-clear-filter>' + esc(t('pcs.filter.clear')) + '</button></td></tr>');
    return;
  }
  renderKeep(body, sortAgents(shown, ov.Pending || {}).map(a => {
    const sel = S.selected.has(a.Id);
    const s = a.Status || {};
    const sub = [a.Hostname && a.Hostname !== a.Name ? a.Hostname : null, a.Ip].filter(Boolean).join(' · ');
    return '<tr class="' + (sel ? 'sel' : '') + '">' +
      '<td class="c"><input type="checkbox" data-sel="' + esc(a.Id) + '"' + (sel ? ' checked' : '') + ' aria-label="' + esc(a.Name) + '"></td>' +
      '<td><div class="stack"><button type="button" class="linkish" data-open="' + esc(a.Id) + '">' + esc(a.Name) + '</button><span class="small muted">' + esc(sub) + '</span>' +
      (s.OsName ? '<span class="small muted">' + esc(s.OsName) + '</span>' : '') + '</div></td>' +
      '<td>' + policyCell(a, true) + '</td>' +
      '<td>' + connCell(a, now) + '</td><td>' + rtpCell(a, now) + '</td><td>' + sigCell(a) + '</td><td>' + scanCell(a) + '</td>' +
      '<td>' + workCell(a, ov.Pending || {}) + '</td></tr>';
  }).join(''));
}

async function sendCmd(ids, cmd) {
  if (!ids.length) return;
  await guarded(async () => {
    const r = await api('command', { AgentIds: ids, Command: cmd });
    toast(t('sent', r.Created.length));
    if (S.tab === 'pcs') refreshPcs();
  });
}

// v: '~' = 그룹 정책 따르기, '-' = 정책 없음, 그 밖 = 정책 ID
// mode: 'unenroll' = 에이전트가 되돌리고 스스로 지운 뒤 목록에서 사라짐 (온라인이어야 함), 'forget' = 목록에서만
async function removePcs(ids, mode) {
  if (!ids.length) return;
  const agents = (S.ov && S.ov.Agents) || [];
  const offline = agents.filter(a => ids.indexOf(a.Id) >= 0 && !a.Online).length;
  let msg;
  if (mode === 'unenroll') msg = t('bulk.unenroll.confirm', ids.length) + (offline ? '\n\n' + t('bulk.unenroll.offline', offline) : '');
  else msg = t('bulk.forget.confirm', ids.length);
  if (!(await ask(msg, t(mode === 'unenroll' ? 'ask.unenroll' : 'ask.forget', ids.length), true))) return;
  await guarded(async () => {
    const r = await api('agent/delete', { Ids: ids, Mode: mode });
    if (mode === 'forget') { ids.forEach(id => S.selected.delete(id)); toast(t('bulk.forget.done', r.Count)); }
    else toast(t('bulk.unenroll.sent', r.Count));
    refreshPcs();
  });
}

async function upgradeAgents(ids) {
  await guarded(async () => {
    const r = await api('agent/upgrade', { AgentIds: ids });
    toast(r.Requested ? t('upd.sent', r.Requested) : t('upd.none'), !r.Requested);
    refreshPcs();
  });
}

async function assignPolicy(ids, v) {
  if (!ids.length) return;
  const pol = ((S.ov && S.ov.Policies) || []).find(p => p.Id === v);
  const msg = v === '~' ? t('confirm.inherit', ids.length) : v === '-' ? t('confirm.unassign', ids.length) : t('confirm.assign', ids.length, pol ? pol.Name : '');
  if (!(await ask(msg, t(v === '~' ? 'ask.inherit' : v === '-' ? 'ask.unassign' : 'ask.assign')))) return;
  await guarded(async () => {
    await api('assign', { AgentIds: ids, PolicyId: v === '~' ? '' : v });
    toast(t('saved'));
    if (S.tab === 'pcs') refreshPcs(); else refreshDetail();
  });
}

// ===== PC 자세히 (서랍) =====
// quiet = 탭을 바꾸거나 로그아웃할 때 (포커스를 돌려주지 않고 탭 타이머도 건드리지 않음)
function closeDrawer(quiet) {
  const wasOpen = !!S.detailId;
  S.detailId = null; S.detail = null;
  const d = $('#drawer');
  d.hidden = true;
  d.innerHTML = '';
  if (!wasOpen || quiet) return;
  if (S.tab !== 'pcs') resumeTabTimer();
  const r = S.drawerReturn;
  S.drawerReturn = null;
  if (r) restoreFocus(r.el, r.key);
}

function resumeTabTimer() {
  stopTimer();
  if (S.tab === 'pcs') startTimer(refreshPcs, 3000);
  else if (S.tab === 'events') startTimer(refreshEvents, 5000);
  else S.timerFn = null;
}

function openDrawer(id) {
  if (!S.detailId) { const a = document.activeElement; S.drawerReturn = { el: a, key: focusKey(a) }; }
  S.detailId = id;
  S.detail = null;
  const d = $('#drawer');
  d.hidden = false;
  d.innerHTML =
    '<div class="drawer-head"><h2 id="d-title"></h2><button type="button" data-d="rename">' + esc(t('d.rename')) + '</button>' +
    '<button type="button" class="ghost" data-d="close" aria-label="' + esc(t('d.close')) + '">✕</button></div>' +
    '<section><h3>' + esc(t('d.status')) + '</h3><dl class="kv" id="d-status"></dl></section>' +
    '<section><h3>' + esc(t('d.actions')) + '</h3><div class="section-actions">' +
    '<button type="button" data-d="rtp.on">' + esc(t('act.on')) + '</button>' +
    menuBtn('off', t('act.off')) +
    '<button type="button" data-d="quick">' + esc(t('act.quick')) + '</button><button type="button" data-d="full">' + esc(t('act.full')) + '</button>' +
    '<button type="button" data-d="sigupdate">' + esc(t('act.sig')) + '</button><button type="button" data-d="refresh">' + esc(t('act.refresh')) + '</button>' +
    '<button type="button" data-d="clean">' + esc(t('act.clean')) + '</button><button type="button" data-d="offline">' + esc(t('act.offline')) + '</button>' +
    menuBtn('assign', t('act.assign')) + menuBtn('group', t('grp.move')) + '</div>' +
    '<form class="row" id="d-custom"><input type="text" id="d-custom-path" placeholder="' + esc(t('d.custom.ph')) + '" aria-label="' + esc(t('act.custom')) + '"><button type="submit">' + esc(t('act.custom')) + '</button></form></section>' +
    '<section><h3>' + esc(t('d.excl')) + '</h3><div id="d-excl"></div>' +
    '<form id="d-excl-add"><p></p><div class="row"><select id="d-excl-kind" aria-label="' + esc(t('lbl.excl.kind1')) + '">' +
    ['Paths', 'Processes', 'Extensions'].map(k => '<option value="' + k + '">' + esc(t('kind.' + k)) + '</option>').join('') + '</select>' +
    '<input type="text" id="d-excl-value" placeholder="' + esc(t('d.excl.value.ph')) + '" aria-label="' + esc(t('lbl.excl.value1')) + '" class="spacer">' +
    '<select id="d-excl-dur" aria-label="' + esc(t('d.excl.dur')) + '">' +
    [0, 30, 60, 120, 240, 480, 1440].map(m => '<option value="' + m + '">' + esc(m ? durLabel(m) : t('dur.keep')) + '</option>').join('') + '</select>' +
    '<button type="submit" class="primary">' + esc(t('d.excl.add')) + '</button></div>' +
    '<p><label class="check" id="d-excl-rt-wrap"><input type="checkbox" id="d-excl-rt" checked>' + esc(t('d.excl.rt')) + '</label><br><span class="small muted">' + esc(t('d.excl.rt.help')) + '</span>' +
    '<br><span class="small muted">' + esc(t('d.excl.dur.help')) + '</span></p></form></section>' +
    '<section><h3>' + esc(t('d.threats')) + '</h3><div id="d-threats"></div></section>' +
    '<section><h3>' + esc(t('d.prot')) + '</h3><dl class="kv" id="d-prot"></dl></section>' +
    '<section><h3>' + esc(t('d.cmds')) + '</h3><div class="table-wrap"><table><thead><tr><th>' + esc(t('col.time')) + '</th><th>' + esc(t('col.cmd')) + '</th><th>' + esc(t('col.state')) + '</th><th>' + esc(t('col.result')) + '</th></tr></thead><tbody id="d-cmds"></tbody></table></div></section>' +
    '<section><h3>' + esc(t('d.events')) + ' <button type="button" class="linkish small" id="d-ev-all">' + esc(t('d.events.all')) + '</button></h3><div class="table-wrap"><table><thead><tr><th>' + esc(t('col.time')) + '</th><th>' + esc(t('col.event')) + '</th><th>' + esc(t('col.by')) + '</th></tr></thead><tbody id="d-events"></tbody></table></div></section>' +
    '<section><h3>' + esc(t('d.danger')) + '</h3>' +
    '<p><button type="button" class="danger" data-d="unenroll">' + esc(t('d.unenroll')) + '</button><br><span class="small muted">' + esc(t('d.unenroll.help')) + '</span></p>' +
    '<p><button type="button" class="danger" data-d="forget">' + esc(t('d.forget')) + '</button><br><span class="small muted">' + esc(t('d.forget.help')) + '</span></p></section>';

  d.addEventListener('click', onDrawerClick);
  $('#d-custom', d).addEventListener('submit', e => {
    e.preventDefault();
    const p = $('#d-custom-path').value.trim();
    if (!p) { toast(t('err.cmd.path'), true); return; }
    sendCmd([S.detailId], { Type: 'scan', ScanType: 'custom', Path: p });
  });
  $('#d-ev-all', d).addEventListener('click', () => { S.evPreset = { agent: S.detailId, span: '30' }; setTab('events'); });
  const kindSel = $('#d-excl-kind', d);
  kindSel.addEventListener('change', () => { $('#d-excl-rt-wrap').hidden = kindSel.value !== 'Paths'; });
  $('#d-excl-add', d).addEventListener('submit', async e => {
    e.preventDefault();
    const v = $('#d-excl-value').value.trim();
    if (!v) { toast(t('err.cmd.value'), true); return; }
    await sendCmd([S.detailId], { Type: 'excl.add', Kind: kindSel.value, Value: v, RealtimeOnly: kindSel.value === 'Paths' && $('#d-excl-rt').checked, Minutes: +$('#d-excl-dur').value });
    $('#d-excl-value').value = '';
  });
  refreshDetail();
  if (S.tab !== 'pcs') startTimer(refreshDetail, 3000);
  $('[data-d="close"]', d).focus();
}

async function onDrawerClick(e) {
  const mb = e.target.closest('[data-menu]');
  if (mb) { const one = S.detailId; openPcMenu(mb, mb.dataset.menu, () => (one ? [one] : [])); return; }
  const b = e.target.closest('[data-d]');
  if (!b) return;
  const id = S.detailId, a = S.detail && S.detail.Agent;
  switch (b.dataset.d) {
    case 'close': closeDrawer(); break;
    case 'rename': {
      if (!a) return;
      const n = prompt(t('d.rename.prompt'), a.Name);
      if (n == null || n.trim() === '' || n.trim() === a.Name) return;
      await guarded(async () => { await api('agent/update', { Id: id, Name: n.trim() }); toast(t('saved')); refreshDetail(); if (S.tab === 'pcs') refreshPcs(); });
      break;
    }
    case 'rtp.on': sendCmd([id], { Type: 'rtp.on' }); break;
    case 'quick': sendCmd([id], { Type: 'scan', ScanType: 'quick' }); break;
    case 'full': if (await ask(t('confirm.full', 1), t('ask.full'))) sendCmd([id], { Type: 'scan', ScanType: 'full' }); break;
    case 'sigupdate': case 'refresh': sendCmd([id], { Type: b.dataset.d }); break;
    case 'clean': if (await ask(t('confirm.clean', 1), t('ask.clean'))) sendCmd([id], { Type: 'threat.clean' }); break;
    case 'offline': if (a && await ask(t('confirm.offline', a.Name), t('ask.offline'), true)) sendCmd([id], { Type: 'scan.offline' }); break;
    case 'restore': {
      const th = ((a && a.Status && a.Status.Threats) || [])[+b.dataset.i];
      if (th && await ask(t('d.restore.confirm', th.Name || '', (th.Resources || []).map(resText).join('\n')), t('ask.restore'), true)) sendCmd([id], { Type: 'threat.restore', Value: th.Name });
      break;
    }
    case 'excl-remove':
      if (await ask(t('d.excl.confirm', exclLabel(b.dataset.kind, b.dataset.value)), t('ask.excl.remove'), true)) sendCmd([id], { Type: 'excl.remove', Kind: b.dataset.kind, Value: b.dataset.value });
      break;
    case 'unenroll':
      if (a && await ask(t('d.unenroll.confirm', a.Name), t('ask.unenroll', 1), true)) await guarded(async () => { await api('agent/delete', { Id: id, Mode: 'unenroll' }); toast(t('sent', 1)); refreshDetail(); });
      break;
    case 'forget':
      if (a && await ask(t('d.forget.confirm', a.Name), t('ask.forget', 1), true)) await guarded(async () => { await api('agent/delete', { Id: id, Mode: 'forget' }); closeDrawer(); if (S.tab === 'pcs') refreshPcs(); });
      break;
  }
}

async function refreshDetail() {
  const id = S.detailId;
  if (!id) return;
  let r;
  try { r = await api('agent?id=' + encodeURIComponent(id)); }
  catch (e) { if (e.status === 404) { closeDrawer(); } return; }
  if (S.detailId !== id) return;
  S.detail = r;
  renderDetail();
}

function kv(k, v) { return '<dt>' + esc(t(k)) + '</dt><dd>' + v + '</dd>'; }

function renderDetail() {
  const r = S.detail, a = r.Agent, s = a.Status || {}, now = r.Now;
  $('#d-title').textContent = a.Name;
  let pol = esc(a.PolicyName || t('pol.none'));
  if (a.PolicyId) {
    pol = '<div class="stack">' + policyCell(a) + (s.PolicyApplied ? '<span class="small muted">' + esc(t('d.policy.applied', fmtTime(s.PolicyApplied))) + '</span>' : '') + '</div>';
    if (a.PolicyId) pol += '<span class="small">' + esc(t('pol.strict.state')) + ' <span class="badge ' + (s.PolicyStrict ? 'ok' : '') + '">' + esc(t(s.PolicyStrict ? 'prot.on' : 'prot.off')) + '</span></span>';
    if (s.PolicyIssues && s.PolicyIssues.length) pol += '<ul class="issues">' + s.PolicyIssues.map(i => '<li>' + esc(issueText(i)) + '</li>').join('') + '</ul>';
  }
  renderKeep($('#d-status'),
    kv('col.conn', connCell(a, now) + (a.Online ? '' : '')) +
    kv('d.rtp', rtpCell(a, now)) +
    kv('d.sig', s.SigVersion ? '<span class="mono">' + esc(s.SigVersion) + '</span> · ' + esc(sigAge(s)) + (s.SigUpdated ? ' <span class="muted small">(' + esc(fmtFull(s.SigUpdated)) + ')</span>' : '') : '—') +
    kv('d.engine', '<span class="mono small">' + esc((s.EngineVersion || '—') + ' / ' + (s.PlatformVersion || '—')) + '</span>') +
    kv('d.quick', esc(s.QuickScanEnd ? fmtFull(s.QuickScanEnd) : t('never'))) +
    kv('d.full', esc(s.FullScanEnd ? fmtFull(s.FullScanEnd) : t('never'))) +
    kv('d.group', esc(a.GroupPath || t('grp.none'))) +
    kv('d.policy', pol) +
    ((s.Iocs || []).length ? kv('d.ioc', s.Iocs.map(x => {
      const p = x.substring(x.indexOf('|') + 1);
      return '<div class="stack"><span class="error">' + esc(t('ioc.mockdir', showSpaces(p))) + '</span>' +
        '<span class="small muted">' + esc(t('d.ioc.help')) + '</span>' +
        '<code class="mono small">' + esc('rmdir /s /q "\\\\?\\' + p.replace(/\\$/, '') + '"') + '</code></div>';
    }).join('')) : '') +
    (s.Busy ? kv('d.busy', '<span class="badge warn">' + esc(t('busy.' + s.Busy)) + '</span>') : '') +
    kv('d.os', esc((s.OsName || '—') + (s.OsBuild ? ' (' + s.OsBuild + ')' : ''))) +
    kv('d.user', esc(s.User || '—')) +
    kv('d.ip', esc([a.Ip].concat((s.Ips || []).filter(x => x !== a.Ip)).filter(Boolean).join(', '))) +
    ((s.Macs || []).length ? kv('d.mac', '<span class="mono">' + esc(s.Macs.join(', ')) + '</span>') : '') +
    kv('d.agent', esc((a.AgentVersion || '') + ' · ' + t('d.enrolled') + ' ' + fmtTime(a.Enrolled) + ' · ' + t('d.lastseen') + ' ' + fmtTime(a.LastSeen))));

  // 제외
  let ex = '';
  if (s.LocalExclIgnored) ex += '<p class="note">' + esc(t('d.excl.ignored')) + '</p>';
  if (s.ExclHidden) ex += '<p class="muted">' + esc(t('d.excl.hidden')) + '</p>';
  else if (a.Status) {
    const group = (k, label, list) => {
      list = list || [];
      return '<h3 class="small muted">' + esc(t(label)) + ' (' + list.length + ')</h3>' +
        (list.length ? '<ul class="excl-list">' + list.map(v => {
          let txt = esc(showSpaces(v)), tag = '';
          if (k === 'Paths') {
            const sc = scopeOf(v);
            txt = esc(showSpaces(sc.base));
            tag = '<span class="badge ' + (sc.scope === 'rt' ? 'ok' : '') + '">' + esc(t('scope.' + sc.scope)) + '</span>';
          }
          const norm = x => String(x || '').trim().replace(/\\+$/, '').toLowerCase();
          const timed = (s.TimedExcl || []).find(te => te.Kind === k && norm(te.Value) === norm(v));
          if (timed) tag += '<span class="badge warn">' + esc(t('d.excl.until', fmtTime(timed.Until))) + '</span>';
          const risk = riskOf(s, k, v);
          if (risk) tag += '<span class="badge bad">' + esc(t('risk.' + risk)) + '</span>';
          return '<li><span class="v mono">' + txt + '</span>' + tag + '<button type="button" class="icon danger" data-d="excl-remove" data-kind="' + k + '" data-value="' + esc(v) + '" aria-label="' + esc(t('d.excl.remove')) + '">✕</button></li>';
        }).join('') + '</ul>' : '<p class="muted small">' + esc(t('d.excl.none')) + '</p>');
    };
    ex += group('Paths', 'd.excl.paths', s.ExclPaths) + group('Processes', 'd.excl.procs', s.ExclProcesses) + group('Extensions', 'd.excl.exts', s.ExclExtensions);
  }
  renderKeep($('#d-excl'), ex);

  // 위협
  const th = s.Threats || [];
  renderKeep($('#d-threats'), !a.Status ? '' : !th.length ? '<p class="muted small">' + esc(t('d.threats.none')) + '</p>' :
    '<div class="table-wrap"><table><thead><tr><th>' + esc(t('col.time')) + '</th><th>' + esc(t('col.threat')) + '</th><th>' + esc(t('col.sev')) + '</th><th>' + esc(t('col.tstatus')) + '</th><th></th></tr></thead><tbody>' +
    th.map((x, i) =>
      '<tr><td class="nowrap">' + esc(fmtTime(x.Detected)) + '</td>' +
      '<td class="break"><div class="stack"><span' + (x.Active ? ' class="error"' : '') + '>' + esc(x.Name || ('#' + x.Id)) + '</span>' +
      (x.Resources || []).map(r => '<span class="small muted mono">' + esc(resText(r)) + '</span>').join('') + '</div></td>' +
      '<td>' + sevBadge(x.Severity) + '</td>' +
      '<td class="nowrap"><span class="badge ' + (x.Active ? 'bad' : x.Status === 2 || x.Status === 3 || x.Status === 4 ? 'ok' : '') + '">' + esc(tstText(x.Status)) + '</span></td>' +
      '<td>' + (x.Status === 3 && x.Name ? '<button type="button" data-d="restore" data-i="' + i + '">' + esc(t('d.restore')) + '</button>' : '') + '</td></tr>').join('') +
    '</tbody></table></div>');

  // 보호 설정
  const onOff = v => v == null ? '—' : esc(t(v ? 'prot.on' : 'prot.off'));
  const asr = s.Asr || [];
  renderKeep($('#d-prot'), !a.Status ? '' :
    kv('prot.pua', esc(modeText(s.Pua))) +
    kv('prot.cfa', esc(modeText(s.Cfa))) +
    kv('prot.apps', (s.CfaApps || []).length ? (s.CfaApps || []).map(x => '<span class="mono small">' + esc(x) + '</span>').join('<br>') : esc(t('prot.none'))) +
    kv('prot.net', esc(modeText(s.NetProtect))) +
    kv('prot.cpu', s.CpuLoad == null ? '—' : esc(s.CpuLoad + '%')) +
    kv('prot.rem', onOff(s.RemovableScan)) +
    kv('prot.asr', asr.length ? asr.map(r => '<span class="small">' + esc(asrName(r.Id)) + ' — <strong>' + esc(modeText(r.Action)) + '</strong></span>').join('<br>') : esc(t('prot.none'))));

  renderKeep($('#d-cmds'), r.Commands.length ? r.Commands.map(c =>
    '<tr><td class="nowrap">' + esc(fmtTime(c.Created)) + '</td><td>' + esc(commandText(c)) + '</td><td>' + stateBadge(c.State) + '</td>' +
    '<td class="small">' + esc(c.Error ? errorText(c.Error) : infoText(c.Info)) + '</td></tr>').join('')
    : '<tr><td colspan="4" class="empty">—</td></tr>');
  renderKeep($('#d-events'), r.Events.length ? r.Events.map(e =>
    '<tr><td class="nowrap">' + esc(fmtTime(e.Time)) + '</td><td class="break"><span class="' + (eventClass(e) === 'bad' ? 'error' : '') + '">' + esc(eventText(e)) + '</span></td><td class="small muted nowrap">' + esc(byText(e.By)) + '</td></tr>').join('')
    : '<tr><td colspan="3" class="empty">—</td></tr>');
}

// ===== 정책 =====
async function showPolicies() {
  $('#main').innerHTML = '<div class="row"><h1>' + esc(t('pol.title')) + '</h1><span class="spacer"></span><button type="button" class="primary" id="pol-new">' + esc(t('pol.new')) + '</button></div>' +
    '<p class="muted">' + esc(t('pol.help')) + '</p><div class="split"><nav class="list-nav" id="pol-list"></nav><div id="pol-edit"></div></div>';
  $('#pol-new').addEventListener('click', async () => {
    if (S.editDirty && !(await ask(t('pol.discard'), t('ask.discard'), true))) return;
    editPolicy({ Id: null, Name: '', EnforceRealtime: true, Exclusions: [], Schedule: null, SigMaxAgeDays: 0, StrictExclusions: false, Pua: null, Cfa: null, CfaApps: [], NetProtect: null, Asr: [], CpuLoad: null, RemovableScan: null, UsbScan: false, SmartScreen: null, EdgeSmartScreen: null, HideVirusUi: false, Gpo: [] });
  });
  $('#pol-list').addEventListener('click', async e => {
    const b = e.target.closest('[data-pol]');
    if (!b) return;
    if (S.editDirty && !(await ask(t('pol.discard'), t('ask.discard'), true))) return;
    const p = S.policies.find(x => x.Id === b.dataset.pol);
    if (p) editPolicy(JSON.parse(JSON.stringify(p)));
  });
  await guarded(async () => {
    const [pols, ov] = await Promise.all([api('policies'), api('overview')]);
    S.policies = pols; S.ov = ov;
    renderPolicyList();
    if (S.editId) { const p = pols.find(x => x.Id === S.editId); if (p) editPolicy(JSON.parse(JSON.stringify(p))); else S.editId = null; }
    if (!S.editId && pols.length) editPolicy(JSON.parse(JSON.stringify(pols[0])));
    if (!pols.length) $('#pol-edit').innerHTML = '<div class="card empty">' + esc(t('pol.empty')) + '</div>';
  });
}

// 정책 편집기 아래: 이 정책을 쓰는 곳 (지정은 PC 탭에서 그룹·PC를 골라서)
function policyUsageHtml(p) {
  let h = '<h3>' + esc(t('pol.usage')) + '</h3>';
  if (!p.Id) return h + '<p class="small muted">' + esc(t('pol.usage.new')) + '</p>';
  const agents = (S.ov && S.ov.Agents) || [];
  const using = agents.filter(a => a.PolicyId === p.Id);
  const direct = using.filter(a => a.PolicyFrom === 'pc').length;
  const groups = groupsList().filter(g => g.PolicyId === p.Id).map(g => groupPath(g.Id));
  h += '<p>' + esc(t('pol.usage.pcs', using.length, direct, using.length - direct)) + '</p>';
  h += '<p class="small">' + esc(groups.length ? t('pol.groups', groups.join(', ')) : t('pol.usage.nogroup')) + '</p>';
  h += '<p class="small muted">' + esc(t('pol.usage.help')) + '</p>';
  if (using.length) h += '<p><button type="button" id="p-show-pcs">' + esc(t('pol.usage.show')) + '</button></p>';
  return h;
}

function renderPolicyList() {
  const count = id => (S.ov ? S.ov.Agents.filter(a => a.PolicyId === id).length : 0);
  $('#pol-list').innerHTML = S.policies.map(p =>
    '<button type="button" data-pol="' + esc(p.Id) + '" aria-current="' + (p.Id === S.editId) + '"><span>' + esc(p.Name) + '</span><span class="muted small">' + esc(t('pol.list.count', count(p.Id))) + '</span></button>').join('');
}

function editPolicy(p) {
  S.edit = p;
  S.editId = p.Id;
  S.editDirty = false;
  renderPolicyList();
  const sch = p.Schedule || { Day: 0, TimeMinutes: 120, ScanType: 1 };
  const days = [0, 1, 2, 3, 4, 5, 6, 7, 8].map(d => '<option value="' + d + '"' + (sch.Day === d ? ' selected' : '') + '>' + esc(t('day.' + d)) + '</option>').join('');
  const sig = [0, 1, 3, 7, 14].map(d => '<option value="' + d + '"' + (p.SigMaxAgeDays === d ? ' selected' : '') + '>' + esc(d ? t('pol.sig.days', d) : t('pol.sig.off')) + '</option>').join('');
  $('#pol-edit').innerHTML = '<form class="card" id="pol-form">' +
    '<label class="field"><span>' + esc(t('pol.name')) + '</span><input type="text" id="p-name" maxlength="80" required value="' + esc(p.Name) + '"></label>' +
    (p.Id ? '<p class="small muted">' + esc(t('pol.version', p.Version, fmtTime(p.Updated))) + '</p>' : '') +
    '<h3>' + esc(t('d.rtp')) + '</h3><label class="check"><input type="checkbox" id="p-rtp"' + (p.EnforceRealtime ? ' checked' : '') + '>' + esc(t('pol.rtp')) + '</label>' +
    '<p class="small muted">' + esc(t('pol.rtp.help')) + '</p>' +
    '<h3>' + esc(t('pol.excl')) + '</h3><p class="small muted">' + esc(t('pol.excl.help')) + '</p><div class="excl-rows" id="p-excl"></div>' +
    '<p><button type="button" id="p-excl-add">' + esc(t('pol.excl.add')) + '</button></p>' +
    '<label class="check"><input type="checkbox" id="p-strict"' + (p.StrictExclusions ? ' checked' : '') + '>' + esc(t('pol.strict')) + '</label>' +
    '<p class="small muted">' + esc(t('pol.strict.help')) + '</p>' +
    '<h3>' + esc(t('pol.sched')) + '</h3><label class="check"><input type="checkbox" id="p-sch"' + (p.Schedule ? ' checked' : '') + '>' + esc(t('pol.sched')) + '</label>' +
    '<div class="row" id="p-sch-fields"><label class="field"><span>' + esc(t('pol.sched.day')) + '</span><select id="p-day">' + days + '</select></label>' +
    '<label class="field"><span>' + esc(t('pol.sched.time')) + '</span><input type="time" id="p-time" value="' + minutesToHm(sch.TimeMinutes) + '"></label>' +
    '<label class="field"><span>' + esc(t('pol.sched.type')) + '</span><select id="p-stype"><option value="1"' + (sch.ScanType === 1 ? ' selected' : '') + '>' + esc(t('stype.1')) + '</option><option value="2"' + (sch.ScanType === 2 ? ' selected' : '') + '>' + esc(t('stype.2')) + '</option></select></label></div>' +
    '<p class="small muted">' + esc(t('pol.sched.help')) + '</p>' +
    '<h3>' + esc(t('d.sig')) + '</h3><label class="field"><span>' + esc(t('pol.sig')) + '</span><select id="p-sig">' + sig + '</select></label>' +
    protEditorHtml(p) +
    gpoEditorHtml(p) +
    policyUsageHtml(p) +
    '<p class="error" id="p-err" role="alert"></p><div class="row"><button type="submit" class="primary">' + esc(t('pol.save')) + '</button><span class="muted small" id="p-dirty"></span><span class="spacer"></span>' +
    (p.Id ? '<button type="button" class="danger" id="p-del">' + esc(t('pol.delete')) + '</button>' : '') + '</div></form>';

  const f = $('#pol-form');
  const dirty = () => { S.editDirty = true; $('#p-dirty').textContent = t('pol.unsaved'); };
  f.addEventListener('input', dirty);
  f.addEventListener('change', dirty);
  f.addEventListener('change', renderPresetState);
  const schToggle = () => { $('#p-sch-fields').hidden = !$('#p-sch').checked; };
  $('#p-sch').addEventListener('change', schToggle);
  schToggle();
  renderPolicyExcl();
  renderPolicyApps();
  renderPolicyAsrCustom();
  renderPolicyGpo();
  renderPresetState();
  $('#p-gpo-add').addEventListener('click', () => openGpoDialog(null));
  $('#p-gpo').addEventListener('click', e => {
    const ed = e.target.closest('[data-gpo-edit]');
    if (ed) { openGpoDialog(S.edit.Gpo[+ed.dataset.gpoEdit]); return; }
    const rm = e.target.closest('[data-gpo-rm]');
    if (rm) { S.edit.Gpo.splice(+rm.dataset.gpoRm, 1); renderPolicyGpo(); dirty(); $('#p-gpo-add').focus(); }
  });
  f.addEventListener('click', e => {
    const b = e.target.closest('[data-preset]');
    if (!b) return;
    $('#p-strict').checked = true;
    $('#p-usb').value = '1';
    PRESET_ASR.forEach(id => { const sel = $('[data-asr="' + id + '"]'); if (sel) sel.value = b.dataset.preset; });
    dirty();
    renderPresetState();
    toast(t('pol.preset.done'));
  });
  $('#p-apps-add').addEventListener('click', () => { readPolicyApps(); S.edit.CfaApps.push(''); renderPolicyApps(); dirty(); const ins = $$('#p-apps input'); if (ins.length) ins[ins.length - 1].focus(); });
  $('#p-apps').addEventListener('click', e => { const b = e.target.closest('[data-rm-app]'); if (!b) return; readPolicyApps(); S.edit.CfaApps.splice(+b.dataset.rmApp, 1); renderPolicyApps(); dirty(); $('#p-apps-add').focus(); });
  $('#p-asr-add').addEventListener('click', () => { readPolicyAsrCustom(); S.editAsrCustom.push({ Id: '', Action: 2 }); renderPolicyAsrCustom(); dirty(); const ins = $$('#p-asr-custom input'); if (ins.length) ins[ins.length - 1].focus(); });
  $('#p-asr-custom').addEventListener('click', e => { const b = e.target.closest('[data-rm-asr]'); if (!b) return; readPolicyAsrCustom(); S.editAsrCustom.splice(+b.dataset.rmAsr, 1); renderPolicyAsrCustom(); dirty(); $('#p-asr-add').focus(); });
  $('#p-excl-add').addEventListener('click', () => { readPolicyExcl(); S.edit.Exclusions.push({ Kind: 'Paths', Value: '', RealtimeOnly: true }); renderPolicyExcl(); dirty(); const ins = $$('#p-excl input[type=text]'); if (ins.length) ins[ins.length - 1].focus(); });
  $('#p-excl').addEventListener('click', e => {
    const b = e.target.closest('[data-rm]');
    if (!b) return;
    readPolicyExcl(); S.edit.Exclusions.splice(+b.dataset.rm, 1); renderPolicyExcl(); dirty();
    $('#p-excl-add').focus();
  });
  $('#p-excl').addEventListener('change', e => { if (e.target.matches('select')) { readPolicyExcl(); renderPolicyExcl(); } });
  f.addEventListener('submit', async e => { e.preventDefault(); await savePolicy(); });
  const show = $('#p-show-pcs');
  if (show) show.addEventListener('click', () => { S.pcPol = p.Id; S.pcGroup = ''; setTab('pcs'); });
  const del = $('#p-del');
  if (del) del.addEventListener('click', async () => {
    if (!(await ask(t('pol.delete.confirm', p.Name), t('ask.pol.delete'), true))) return;
    await guarded(async () => {
      await api('policy/delete', { Id: p.Id });
      S.editId = null; S.editDirty = false;
      toast(t('saved'));
      await showPolicies();
      const nb = $('#pol-new');
      if (nb) nb.focus();
    });
  });
}

// ----- 정책: 보호 설정 -----
function modeSelect(id, v, modes) {
  return '<select id="' + id + '"><option value=""' + (v == null ? ' selected' : '') + '>' + esc(t('pol.unmanaged')) + '</option>' +
    modes.map(m => '<option value="' + m + '"' + (v === m ? ' selected' : '') + '>' + esc(modeText(m)) + '</option>').join('') + '</select>';
}

function protEditorHtml(p) {
  if (!Array.isArray(p.CfaApps)) p.CfaApps = [];
  S.editAsrCustom = (p.Asr || []).filter(r => !ASR_RULES.some(k => k[0] === r.Id)).map(r => ({ Id: r.Id, Action: r.Action }));
  const cpus = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
  if (p.CpuLoad != null && cpus.indexOf(p.CpuLoad) < 0) cpus.push(p.CpuLoad);
  cpus.sort((a, b) => a - b);
  const cpu = '<select id="p-cpu"><option value="">' + esc(t('pol.unmanaged')) + '</option>' +
    cpus.map(c => '<option value="' + c + '"' + (p.CpuLoad === c ? ' selected' : '') + '>' + c + '%</option>').join('') + '</select>';
  const rem = '<select id="p-rem"><option value="">' + esc(t('pol.unmanaged')) + '</option>' +
    '<option value="true"' + (p.RemovableScan === true ? ' selected' : '') + '>' + esc(t('prot.on')) + '</option>' +
    '<option value="false"' + (p.RemovableScan === false ? ' selected' : '') + '>' + esc(t('prot.off')) + '</option></select>';
  const onOffSel = (id, v) => '<select id="' + id + '"><option value="">' + esc(t('pol.unmanaged')) + '</option>' +
    '<option value="1"' + (v === 1 ? ' selected' : '') + '>' + esc(t('prot.on')) + '</option>' +
    '<option value="0"' + (v === 0 ? ' selected' : '') + '>' + esc(t('prot.off')) + '</option></select>';
  const usb = '<select id="p-usb"><option value="">' + esc(t('pol.unmanaged')) + '</option>' +
    '<option value="1"' + (p.UsbScan ? ' selected' : '') + '>' + esc(t('prot.on')) + '</option></select>';
  const cur = {};
  (p.Asr || []).forEach(r => { cur[r.Id] = r.Action; });
  const field = (label, ctl, help) => '<label class="field"><span>' + esc(t(label)) + '</span>' + ctl + '</label>' + (help ? '<p class="small muted">' + esc(t(help)) + '</p>' : '');
  return '<h3>' + esc(t('pol.prot')) + '</h3><p class="small muted">' + esc(t('pol.prot.help')) + '</p>' +
    field('prot.pua', modeSelect('p-pua', p.Pua, [0, 2, 1]), 'pol.pua.help') +
    field('prot.cfa', modeSelect('p-cfa', p.Cfa, [0, 2, 1]), 'pol.cfa.help') +
    '<p class="small"><strong>' + esc(t('prot.apps')) + '</strong></p><div class="excl-rows" id="p-apps"></div>' +
    '<p><button type="button" id="p-apps-add">' + esc(t('pol.apps.add')) + '</button></p>' +
    field('prot.net', modeSelect('p-net', p.NetProtect, [0, 2, 1]), 'pol.net.help') +
    field('prot.cpu', cpu, 'pol.cpu.help') +
    field('prot.rem', rem, 'pol.rem.help') +
    field('prot.usb', usb, 'pol.usb.help') +
    field('prot.ss', onOffSel('p-ss', p.SmartScreen), 'pol.ss.help') +
    field('prot.edge', onOffSel('p-edge', p.EdgeSmartScreen), 'pol.edge.help') +
    '<p><label class="check"><input type="checkbox" id="p-hideui"' + (p.HideVirusUi ? ' checked' : '') + '>' + esc(t('prot.hideui')) + '</label></p><p class="small muted">' + esc(t('pol.hideui.help')) + '</p>' +
    '<h3>' + esc(t('pol.asr')) + '</h3><p class="small muted">' + esc(t('pol.asr.help')) + '</p>' +
    '<div class="note"><strong>' + esc(t('pol.preset')) + '</strong><p class="small">' + esc(t('pol.preset.help')) + '</p>' +
    '<p class="small"><strong>' + esc(t('pol.preset.state')) + '</strong></p><div id="p-preset-state" class="small"></div>' +
    '<div class="row"><button type="button" data-preset="2">' + esc(t('pol.preset.audit')) + '</button><button type="button" data-preset="1">' + esc(t('pol.preset.block')) + '</button></div></div><p></p>' +
    '<div class="table-wrap"><table><thead><tr><th>' + esc(t('lbl.asr.rule')) + '</th><th>' + esc(t('lbl.asr.action')) + '</th></tr></thead><tbody id="p-asr">' + ASR_RULES.map(r =>
      '<tr><td class="small">' + esc(S.lang === 'ko' ? r[1] : r[2]) + '<br><span class="muted mono">' + esc(r[0]) + '</span></td>' +
      '<td>' + modeSelect('asr-' + r[0], cur[r[0]] == null ? null : cur[r[0]], ASR_MODES).replace('<select ', '<select data-asr="' + r[0] + '" aria-label="' + esc(r[2]) + '" ') + '</td></tr>').join('') +
    '</tbody></table></div>' +
    '<p class="small"><strong>' + esc(t('pol.asr.custom')) + '</strong></p><div class="excl-rows" id="p-asr-custom"></div>' +
    '<p><button type="button" id="p-asr-add">' + esc(t('pol.asr.add')) + '</button></p>';
}

// 권장 설정이 지금 편집 중인 정책에 얼마나 들어 있는지 (아이콘 + 글자, 색만으로 구분하지 않음)
function renderPresetState() {
  const box = $('#p-preset-state');
  if (!box) return;
  const rows = [];
  let on = 0, audit = 0;
  const row = (mark, name, val) => rows.push('<li>' + esc(t('pre.' + mark)) + ' ' + esc(name) + ' — <strong>' + esc(val) + '</strong></li>');
  const strict = $('#p-strict').checked, usb = $('#p-usb').value === '1';
  if (strict) on++;
  row(strict ? 'ok' : 'no', t('pol.strict.state').replace(/:$/, ''), t(strict ? 'pre.on' : 'pre.off'));
  if (usb) on++;
  row(usb ? 'ok' : 'no', t('prot.usb'), usb ? t('pre.on') : t('pol.unmanaged'));
  PRESET_ASR.forEach(id => {
    const sel = $('[data-asr="' + id + '"]');
    const v = sel && sel.value !== '' ? +sel.value : null;
    if (v === 1) on++;
    else if (v === 2 || v === 6) { on++; if (v === 2) audit++; }   // 경고(6)는 막되 사용자가 넘길 수 있음
    row(v === 1 ? 'ok' : v === 2 || v === 6 ? 'part' : 'no', asrName(id), v == null ? t('pol.unmanaged') : modeText(v));
  });
  const total = 2 + PRESET_ASR.length;
  box.innerHTML = '<p>' + esc(t('pol.preset.sum', total, on) + (audit ? t('pol.preset.sum.audit', audit) : '')) + '</p><ul class="plain">' + rows.join('') + '</ul>';
}

function renderPolicyApps() {
  const list = S.edit.CfaApps;
  $('#p-apps').innerHTML = list.length ? list.map((v, i) =>
    '<div class="excl-row two"><input type="text" data-app value="' + esc(v) + '" placeholder="' + esc(t('pol.apps.ph')) + '" aria-label="' + esc(t('lbl.app', i + 1)) + '">' +
    '<button type="button" class="icon danger" data-rm-app="' + i + '" aria-label="' + esc(t('lbl.app.remove', i + 1)) + '">✕</button></div>').join('')
    : '<p class="muted small">' + esc(t('pol.apps.none')) + '</p>';
}
function readPolicyApps() { S.edit.CfaApps = $$('#p-apps [data-app]').map(i => i.value.trim()); }

function renderPolicyAsrCustom() {
  $('#p-asr-custom').innerHTML = S.editAsrCustom.map((r, i) =>
    '<div class="excl-row guid"><input type="text" data-asr-id value="' + esc(r.Id) + '" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" aria-label="' + esc(t('lbl.asr.id', i + 1)) + '" class="mono">' +
    '<select data-asr-act aria-label="' + esc(t('lbl.asr.act', i + 1)) + '">' + ASR_MODES.map(m => '<option value="' + m + '"' + (r.Action === m ? ' selected' : '') + '>' + esc(modeText(m)) + '</option>').join('') + '</select>' +
    '<button type="button" class="icon danger" data-rm-asr="' + i + '" aria-label="' + esc(t('lbl.asr.remove', i + 1)) + '">✕</button></div>').join('');
}
function readPolicyAsrCustom() {
  S.editAsrCustom = $$('#p-asr-custom .excl-row').map(r => ({ Id: $('[data-asr-id]', r).value.trim().toLowerCase(), Action: +$('[data-asr-act]', r).value }));
}

function readPolicyProt(p) {
  const num = id => { const v = $('#' + id).value; return v === '' ? null : +v; };
  p.Pua = num('p-pua'); p.Cfa = num('p-cfa'); p.NetProtect = num('p-net'); p.CpuLoad = num('p-cpu');
  const rem = $('#p-rem').value;
  p.RemovableScan = rem === '' ? null : rem === 'true';
  p.UsbScan = $('#p-usb').value === '1';
  p.SmartScreen = num('p-ss'); p.EdgeSmartScreen = num('p-edge');
  p.HideVirusUi = $('#p-hideui').checked;
  readPolicyApps();
  p.CfaApps = S.edit.CfaApps.filter(Boolean);
  readPolicyAsrCustom();
  const asr = $$('#p-asr [data-asr]').filter(s => s.value !== '').map(s => ({ Id: s.dataset.asr, Action: +s.value }));
  S.editAsrCustom.filter(r => r.Id).forEach(r => { if (!asr.some(x => x.Id === r.Id)) asr.push(r); });
  p.Asr = asr;
}

// ----- 정책: 로컬 그룹 정책 (관리 템플릿, 컴퓨터 구성) -----
function gpoEditorHtml(p) {
  if (!Array.isArray(p.Gpo)) p.Gpo = [];
  return '<h3>' + esc(t('gpo.title')) + '</h3><p class="small muted">' + esc(t('gpo.help')) + '</p>' +
    '<div id="p-gpo" class="gpo-rows"></div><p><button type="button" id="p-gpo-add">' + esc(t('gpo.add')) + '</button></p>';
}

function renderPolicyGpo() {
  const list = S.edit.Gpo || [];
  $('#p-gpo').innerHTML = list.length ? list.map((g, i) =>
    '<div class="gpo-row"><div class="stack"><strong>' + esc(g.Name || g.Id) + '</strong>' +
    (g.Category ? '<span class="small muted">' + esc(g.Category) + '</span>' : '') +
    '<span class="small"><span class="badge ' + (g.State === 'enabled' ? 'ok' : '') + '">' + esc(t('gpo.' + g.State)) + '</span> ' + esc(g.Summary || '') + '</span></div>' +
    '<div class="row"><button type="button" data-gpo-edit="' + i + '">' + esc(t('gpo.edit')) + '</button>' +
    '<button type="button" class="icon danger" data-gpo-rm="' + i + '" aria-label="' + esc(t('lbl.gpo.remove', g.Name || g.Id)) + '">✕</button></div></div>').join('')
    : '<p class="muted small">' + esc(t('gpo.none')) + '</p>';
}

// 분류 나무 (언어마다 한 번 받아 둠)
async function gpoCatalog() {
  if (S.gpoCat && S.gpoCat.lang === S.lang) return S.gpoCat;
  const r = await api('gpo/tree?lang=' + S.lang);
  const cats = {}, pols = {};
  r.Categories.forEach(c => { cats[c.Id] = { Id: c.Id, Name: c.Name, Parent: c.Parent, kids: [], pols: [] }; });
  const root = { Id: '', Name: t('gpo.root'), kids: [], pols: [] };
  Object.keys(cats).forEach(id => { const c = cats[id]; (cats[c.Parent] || root).kids.push(c); });
  r.Policies.forEach(x => { pols[x.Id] = x; (cats[x.Cat] || root).pols.push(x); });
  const byName = (a, b) => (a.Name || '').localeCompare(b.Name || '', S.lang);
  Object.keys(cats).concat(['']).forEach(id => { const c = id ? cats[id] : root; c.kids.sort(byName); c.pols.sort(byName); });
  S.gpoCat = { lang: S.lang, cats: cats, pols: pols, root: root };
  return S.gpoCat;
}
function gpoCatPath(cat, id) {
  const names = [];
  for (let c = cat.cats[id], i = 0; c && i < 30; c = cat.cats[c.Parent], i++) names.unshift(c.Name);
  return names;
}

// 그룹 정책 고르기·옵션 창. setting = 고칠 설정 (null이면 새로)
async function openGpoDialog(setting) {
  // 열 때마다 새로 만듦 (이벤트 처리기가 쌓이지 않게)
  const old = $('#gpo-dlg');
  if (old) old.remove();
  const dlg = document.createElement('dialog');
  dlg.id = 'gpo-dlg'; dlg.className = 'gpo-dlg';
  dlg.setAttribute('aria-labelledby', 'gpo-title');
  dlg.addEventListener('close', () => dlg.remove());
  document.body.appendChild(dlg);
  dlg.innerHTML = '<div class="gpo-head"><h2 id="gpo-title">' + esc(t(setting ? 'gpo.edit.title' : 'gpo.add')) + '</h2>' +
    '<input type="search" id="gpo-q" placeholder="' + esc(t('gpo.search')) + '" aria-label="' + esc(t('gpo.search')) + '">' +
    '<p class="small muted gpo-status" id="gpo-status" role="status"></p><span class="spacer"></span>' +
    '<button type="button" class="ghost" data-gpo-close aria-label="' + esc(t('d.close')) + '">✕</button></div>' +
    '<div class="gpo-body"><div class="gpo-nav" id="gpo-nav"><p class="muted">' + esc(t('gpo.loading')) + '</p></div><div class="gpo-form" id="gpo-form"></div></div>';
  dlg.addEventListener('click', e => { if (e.target.closest('[data-gpo-close]')) dlg.close(); });
  dlg.showModal();
  let cat;
  try { cat = await gpoCatalog(); } catch (e) { $('#gpo-nav').innerHTML = '<p class="error">' + esc(errMsg(e)) + '</p>'; return; }
  let here = '';
  const nav = $('#gpo-nav');
  const showFolder = id => {
    here = id;
    const c = id ? cat.cats[id] : cat.root;
    const path = id ? gpoCatPath(cat, id) : [];
    nav.innerHTML = '<div class="gpo-crumb"><button type="button" class="linkish" data-gpo-cat="">' + esc(t('gpo.root')) + '</button>' +
      path.map((n, i) => { let pid = id; for (let k = path.length - 1; k > i; k--) pid = cat.cats[pid].Parent; return ' / <button type="button" class="linkish" data-gpo-cat="' + esc(pid) + '">' + esc(n) + '</button>'; }).join('') + '</div>' +
      '<ul class="gpo-items">' + c.kids.map(k => '<li><button type="button" data-gpo-cat="' + esc(k.Id) + '">📁 ' + esc(k.Name) + '</button></li>').join('') +
      c.pols.map(x => '<li><button type="button" data-gpo-pol="' + esc(x.Id) + '">' + esc(x.Name) + '</button></li>').join('') + '</ul>';
  };
  const showSearch = q => {
    q = q.toLowerCase();
    const hits = Object.keys(cat.pols).map(k => cat.pols[k]).filter(x => (x.Name || '').toLowerCase().indexOf(q) >= 0).slice(0, 200);
    $('#gpo-status').textContent = t('gpo.results', hits.length);
    nav.innerHTML = '<ul class="gpo-items">' +
      hits.map(x => '<li><button type="button" data-gpo-pol="' + esc(x.Id) + '">' + esc(x.Name) + '<br><span class="small muted">' + esc(gpoCatPath(cat, x.Cat).join(' / ')) + '</span></button></li>').join('') + '</ul>';
  };
  nav.addEventListener('click', e => {
    const c = e.target.closest('[data-gpo-cat]');
    if (c) {
      showFolder(c.dataset.gpoCat);
      const first = $('.gpo-items button', nav) || $$('.gpo-crumb button', nav).pop();
      if (first) first.focus();
      return;
    }
    const pb = e.target.closest('[data-gpo-pol]');
    if (pb) { $$('#gpo-nav [aria-current]').forEach(x => x.removeAttribute('aria-current')); pb.setAttribute('aria-current', 'true'); showGpoForm(pb.dataset.gpoPol, null); }
  });
  let qt;
  $('#gpo-q').addEventListener('input', e => { clearTimeout(qt); const v = e.target.value.trim(); qt = setTimeout(() => { if (v) showSearch(v); else { $('#gpo-status').textContent = ''; showFolder(here); } }, 200); });
  if (setting) {
    const x = cat.pols[setting.Id];
    showFolder(x && cat.cats[x.Cat] ? x.Cat : '');
    showGpoForm(setting.Id, setting);
  } else { showFolder(''); $('#gpo-form').innerHTML = '<p class="muted">' + esc(t('gpo.pick')) + '</p>'; $('#gpo-q').focus(); }
}

async function showGpoForm(id, setting) {
  const box = $('#gpo-form');
  box.innerHTML = '<p class="muted">' + esc(t('gpo.loading')) + '</p>';
  let d;
  try { d = await api('gpo/policy?lang=' + S.lang + '&id=' + encodeURIComponent(id)); } catch (e) { box.innerHTML = '<p class="error">' + esc(errMsg(e)) + '</p>'; return; }
  const vals = (setting && setting.Values) || {};
  const state = setting ? setting.State : 'enabled';
  const els = {};
  d.Elements.forEach(e => { els[e.Id] = e; });
  const used = new Set();
  const ctl = (pr) => {
    const e = els[pr.RefId];
    if (!e) return '';
    used.add(e.Id);
    const v = vals[e.Id];
    const a = ' data-el="' + esc(e.Id) + '" aria-label="' + esc(pr.Label || e.Id) + '"';
    const label = pr.Label ? '<span>' + esc(pr.Label) + '</span>' : '';
    switch (pr.Kind) {
      case 'checkBox': return '<label class="check"><input type="checkbox"' + a + ((v != null ? v === 'true' : pr.DefaultChecked) ? ' checked' : '') + '>' + esc(pr.Label || '') + '</label>';
      case 'dropdownList': {
        const sel = v != null ? +v : pr.DefaultItem;
        return '<label class="field">' + label + '<select' + a + '>' + (e.Required ? '' : '<option value=""></option>') +
          e.Items.map((n, i) => '<option value="' + i + '"' + (i === sel ? ' selected' : '') + '>' + esc(n) + '</option>').join('') + '</select></label>';
      }
      case 'decimalTextBox': case 'longDecimalTextBox':
        return '<label class="field">' + label + '<input type="number"' + a + ' min="' + e.Min + '" max="' + e.Max + '" value="' + esc(v != null ? v : (pr.Default || '')) + '"></label>';
      case 'listBox': case 'multiTextBox':
        return '<label class="field">' + label + '<textarea rows="4" class="mono"' + a + ' placeholder="' + esc(e.ExplicitValue ? t('gpo.pairs') : t('gpo.lines')) + '">' + esc(v || '') + '</textarea></label>';
      case 'comboBox': {
        const lid = 'dl-' + e.Id.replace(/[^\w-]/g, '_');
        return '<label class="field">' + label + '<input type="text" list="' + lid + '"' + a + ' maxlength="' + e.MaxLength + '" value="' + esc(v != null ? v : (pr.Default || '')) + '"></label>' +
          '<datalist id="' + lid + '">' + (pr.Suggestions || []).map(x => '<option value="' + esc(x) + '">').join('') + '</datalist>';
      }
      default:
        return '<label class="field">' + label + '<input type="text"' + a + ' maxlength="' + e.MaxLength + '" value="' + esc(v != null ? v : (pr.Default || '')) + '"></label>';
    }
  };
  let opts = d.Presentation.map(pr => pr.Kind === 'text' ? (pr.Label ? '<p class="small">' + esc(pr.Label) + '</p>' : '') : ctl(pr)).join('');
  // 화면 정의가 없는 요소
  d.Elements.filter(e => !used.has(e.Id)).forEach(e => {
    const kind = e.Type === 'boolean' ? 'checkBox' : e.Type === 'enum' ? 'dropdownList' : e.Type === 'decimal' ? 'decimalTextBox' : e.Type === 'longDecimal' ? 'longDecimalTextBox' : e.Type === 'list' ? 'listBox' : e.Type === 'multiText' ? 'multiTextBox' : 'textBox';
    opts += ctl({ Kind: kind, RefId: e.Id, Label: e.Id, DefaultItem: -1 });
  });
  box.innerHTML = '<h3>' + esc(d.Name) + '</h3><p class="small muted">' + esc(d.Path.join(' / ')) + (d.SupportedOn ? ' · ' + esc(d.SupportedOn) : '') + '</p>' +
    '<fieldset class="gpo-state"><legend>' + esc(t('gpo.state')) + '</legend><div class="row">' +
    '<label class="check"><input type="radio" name="gpo-state" value="enabled"' + (state === 'enabled' ? ' checked' : '') + '>' + esc(t('gpo.enabled')) + '</label>' +
    '<label class="check"><input type="radio" name="gpo-state" value="disabled"' + (state === 'disabled' ? ' checked' : '') + '>' + esc(t('gpo.disabled')) + '</label></div></fieldset>' +
    (opts ? '<fieldset class="gpo-opts" id="gpo-opts"><legend>' + esc(t('gpo.options')) + '</legend>' + opts + '</fieldset>' : '') +
    '<details class="small" open><summary>' + esc(t('gpo.explain')) + '</summary><div class="gpo-explain">' + esc(d.Explain || '') + '</div></details>' +
    '<p class="small muted mono break">' + esc('HKLM\\' + (d.Key || '') + (d.ValueName ? '\\' + d.ValueName : '')) + '</p>' +
    '<p class="error" id="gpo-err"></p><div class="row"><button type="button" class="primary" id="gpo-ok">' + esc(t(setting ? 'gpo.apply' : 'gpo.put')) + '</button>' +
    '<button type="button" data-gpo-close>' + esc(t('gpo.cancel')) + '</button></div>';
  const optBox = $('#gpo-opts');
  const syncState = () => { if (optBox) optBox.disabled = $('input[name="gpo-state"]:checked').value !== 'enabled'; };
  $$('input[name="gpo-state"]').forEach(r => r.addEventListener('change', syncState));
  syncState();
  $('#gpo-ok').addEventListener('click', async () => {
    const st = $('input[name="gpo-state"]:checked').value;
    const values = {};
    if (st === 'enabled') $$('#gpo-opts [data-el]').forEach(x => { values[x.dataset.el] = x.type === 'checkbox' ? String(x.checked) : x.value; });
    $('#gpo-err').textContent = '';
    try { await api('gpo/compile', { Id: d.Id, State: st, Values: values }); }
    catch (e) {
      const p = String(e.code || '').split('|');
      const pr = d.Presentation.find(x => x.RefId === p[1]);
      $('#gpo-err').textContent = errMsg(e) + (pr && pr.Label ? ' — ' + pr.Label : '');
      return;
    }
    // 요약: 옵션 이름: 값
    const sum = st === 'enabled' ? d.Presentation.filter(pr => pr.RefId && els[pr.RefId] && values[pr.RefId] != null).map(pr => {
      const e = els[pr.RefId], v = values[pr.RefId];
      const shown = e.Type === 'boolean' ? (v === 'true' ? '✓' : '✗') : e.Type === 'enum' ? (e.Items[+v] || '') : (e.Type === 'list' || e.Type === 'multiText') ? t('gpo.count', v.split('\n').filter(x => x.trim()).length) : v;
      return (pr.Label || pr.RefId).replace(/[:：]\s*$/, '') + ': ' + shown;
    }).join(' · ') : '';
    const item = { Id: d.Id, Name: d.Name, Category: d.Path.join(' / '), State: st, Values: values, Summary: sum.length > 300 ? sum.substring(0, 300) + '…' : sum };
    const list = S.edit.Gpo || (S.edit.Gpo = []);
    const i = list.findIndex(x => x.Id === d.Id);
    if (i >= 0) list[i] = item; else list.push(item);
    renderPolicyGpo();
    S.editDirty = true;
    const dirtyEl = $('#p-dirty');
    if (dirtyEl) dirtyEl.textContent = t('pol.unsaved');
    $('#gpo-dlg').close();
    toast(t('gpo.added'));
  });
}

function renderPolicyExcl() {
  const list = S.edit.Exclusions;
  $('#p-excl').innerHTML = list.length ? list.map((x, i) =>
    '<div class="excl-row" data-i="' + i + '"><select data-k aria-label="' + esc(t('lbl.excl.kind', i + 1)) + '">' + ['Paths', 'Processes', 'Extensions'].map(k => '<option value="' + k + '"' + (x.Kind === k ? ' selected' : '') + '>' + esc(t('kind.' + k)) + '</option>').join('') + '</select>' +
    '<input type="text" data-v value="' + esc(x.Value) + '" placeholder="' + esc(t('d.excl.value.ph')) + '" aria-label="' + esc(t('lbl.excl.value', i + 1)) + '">' +
    '<label class="check small"' + (x.Kind === 'Paths' ? '' : ' hidden') + '><input type="checkbox" data-rt' + (x.RealtimeOnly ? ' checked' : '') + '>' + esc(t('scope.rt')) + '</label>' +
    '<button type="button" class="icon danger" data-rm="' + i + '" aria-label="' + esc(t('lbl.excl.remove', i + 1)) + '">✕</button></div>').join('')
    : '<p class="muted small">' + esc(t('pol.excl.none')) + '</p>';
}

function readPolicyExcl() {
  S.edit.Exclusions = $$('#p-excl .excl-row').map(r => {
    const kind = $('[data-k]', r).value;
    return { Kind: kind, Value: $('[data-v]', r).value.trim(), RealtimeOnly: kind === 'Paths' && $('[data-rt]', r).checked };
  });
}

async function savePolicy() {
  readPolicyExcl();
  const p = S.edit;
  p.Name = $('#p-name').value.trim();
  if (!p.Name) { toast(t('err.pol.name'), true); return; }
  p.EnforceRealtime = $('#p-rtp').checked;
  p.StrictExclusions = $('#p-strict').checked;
  p.Exclusions = p.Exclusions.filter(x => x.Value);
  if ($('#p-sch').checked) {
    const tm = ($('#p-time').value || '02:00').split(':');
    p.Schedule = { Day: +$('#p-day').value, TimeMinutes: (+tm[0]) * 60 + (+tm[1] || 0), ScanType: +$('#p-stype').value };
  } else p.Schedule = null;
  p.SigMaxAgeDays = +$('#p-sig').value;
  readPolicyProt(p);
  p.Gpo = S.edit.Gpo || [];
  clearPolicyError();
  if (badAsrInput()) { showPolicyError({ code: 'pol.asr' }); return; }
  let saved;
  try { saved = await api('policy/save', { Policy: p }); }
  catch (e) { if (e.code !== 'login') showPolicyError(e); return; }
  S.editId = saved.Id;
  S.editDirty = false;
  toast(t('saved'));
  await showPolicies();
  const sb = $('#pol-form [type=submit]');
  if (sb) sb.focus();
}

// 서버가 정책을 거부한 이유 → 그 칸에 표시하고 포커스
const POLICY_ERR_FIELD = {
  'pol.name': '#p-name', 'pol.pua': '#p-pua', 'pol.cfa': '#p-cfa', 'pol.net': '#p-net', 'pol.cpu': '#p-cpu', 'pol.sig': '#p-sig',
  'pol.day': '#p-day', 'pol.time': '#p-time', 'pol.app': '#p-apps input, #p-apps-add',
  'cmd.kind': '#p-excl select, #p-excl-add', 'cmd.value': '#p-excl input[type=text], #p-excl-add', 'cmd.scantype': '#p-stype',
};
// 사용자 지정 ASR 규칙 중 GUID 형식이 틀린 첫 칸 (서버 오류에는 몇 번째인지가 없어서 여기서 찾음)
const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function badAsrInput() { return $$('#p-asr-custom [data-asr-id]').find(i => i.value.trim() && !GUID_RE.test(i.value.trim())) || null; }

function clearPolicyError() {
  const box = $('#p-err');
  if (box) box.textContent = '';
  $$('#pol-form [aria-invalid]').forEach(x => { x.removeAttribute('aria-invalid'); x.removeAttribute('aria-describedby'); });
}
function showPolicyError(e) {
  const code = String(e.code || '');
  const head = code.split('|')[0];
  const box = $('#p-err');
  if (!box) { toast(errMsg(e), true); return; }
  box.textContent = errMsg(e);
  let field = null;
  if (POLICY_ERR_FIELD[head]) field = $(POLICY_ERR_FIELD[head]);
  else if (head === 'pol.asr') field = badAsrInput() || $('#p-asr-custom [data-asr-id]') || $('#p-asr select');
  else if (head.indexOf('gpo.') === 0) field = $('#p-gpo [data-gpo-edit], #p-gpo-add');
  if (field) {
    if (field.matches('input, select, textarea')) { field.setAttribute('aria-invalid', 'true'); field.setAttribute('aria-describedby', 'p-err'); }
    field.focus();
  } else box.scrollIntoView({ block: 'center' });
}

// ===== 기록 =====
function showEvents() {
  const agents = (S.ov && S.ov.Agents) || [];
  $('#main').innerHTML = '<h1>' + esc(t('ev.title')) + '</h1><p></p><div class="toolbar">' +
    '<select id="ev-pc" aria-label="' + esc(t('col.pc')) + '"><option value="">' + esc(t('ev.filter.pc')) + '</option></select>' +
    '<select id="ev-type" aria-label="' + esc(t('lbl.ev.type')) + '"><option value="">' + esc(t('ev.filter.type')) + '</option>' +
    ['threat', 'asr', 'net', 'rtp', 'excl', 'scan', 'sig', 'policy', 'local', 'agent'].map(k => '<option value="' + k + '">' + esc(t('evt.' + k)) + '</option>').join('') + '</select>' +
    '<input type="search" id="ev-q" placeholder="' + esc(t('ev.search')) + '" aria-label="' + esc(t('ev.search')) + '">' +
    '<input type="date" id="ev-day" aria-label="' + esc(t('ev.day')) + '" title="' + esc(t('ev.day')) + '">' +
    '<select id="ev-span" aria-label="' + esc(t('ev.span')) + '">' + ['1', '7', '30', 'all'].map(k => '<option value="' + k + '">' + esc(t('ev.span.' + k)) + '</option>').join('') + '</select>' +
    '</div><p class="small muted" id="ev-note" aria-live="polite"></p><div class="table-wrap"><table><thead><tr><th>' + esc(t('col.time')) + '</th><th>' + esc(t('col.pc')) + '</th><th>' + esc(t('col.event')) + '</th><th>' + esc(t('col.by')) + '</th></tr></thead><tbody id="ev-body"></tbody></table></div>';
  let q;
  const reload = () => refreshEvents(true);
  const pre = S.evPreset || {};
  S.evPreset = null;
  if (pre.span) $('#ev-span').value = pre.span;
  $('#ev-pc').addEventListener('change', reload);
  $('#ev-type').addEventListener('change', reload);
  $('#ev-day').addEventListener('change', reload);
  $('#ev-span').addEventListener('change', reload);
  // 하루치는 입력하면서, 여러 날은 파일을 많이 읽으므로 Enter(또는 칸을 벗어날 때)에 검색
  $('#ev-q').addEventListener('input', () => { clearTimeout(q); if ($('#ev-span').value === '1') q = setTimeout(reload, 300); });
  $('#ev-q').addEventListener('change', () => { if ($('#ev-span').value !== '1') reload(); });
  $('#ev-body').addEventListener('click', e => { const b = e.target.closest('[data-open]'); if (b) openDrawer(b.dataset.open); });
  guarded(async () => {
    S.ov = await api('overview');
    $('#ev-pc').innerHTML = '<option value="">' + esc(t('ev.filter.pc')) + '</option>' + S.ov.Agents.map(a => '<option value="' + esc(a.Id) + '">' + esc(a.Name) + '</option>').join('');
    if (pre.agent) $('#ev-pc').value = pre.agent;
    refreshEvents(true);
  });
  startTimer(refreshEvents, 5000);
}

// force: 고른 조건이 바뀜. 타이머(5초)는 오늘 하루를 볼 때만 (지난 날·긴 기간은 파일을 다시 읽어야 해서)
async function refreshEvents(force) {
  if (!$('#ev-body')) return;
  const day = $('#ev-day').value, span = $('#ev-span').value;
  if (force !== true && (span !== '1' || (day && day !== S.evToday))) return;
  const qs = new URLSearchParams({ agent: $('#ev-pc').value, type: $('#ev-type').value, q: $('#ev-q').value.trim(), day: day, days: span, limit: '500' });
  let r;
  try { r = await api('events?' + qs.toString()); } catch (e) { return; }
  if (!$('#ev-body')) return;
  const list = r.Events;
  S.evToday = r.Today;
  const dayIn = $('#ev-day');
  dayIn.max = r.Today;
  if (r.Oldest) dayIn.min = r.Oldest;
  if (!dayIn.value) dayIn.value = r.Today;
  $('#ev-note').textContent = t('ev.keep', r.RetentionDays, r.Oldest || '—') + ' · ' + (r.Truncated ? t('ev.more', list.length) : t('ev.auto'));
  const names = {};
  ((S.ov && S.ov.Agents) || []).forEach(a => { names[a.Id] = a.Name; });
  renderKeep($('#ev-body'), list.length ? list.map(e =>
    '<tr><td class="nowrap">' + esc(fmtTime(e.Time)) + '</td><td class="nowrap">' + (names[e.AgentId] ? '<button type="button" class="linkish" data-open="' + esc(e.AgentId) + '">' + esc(names[e.AgentId]) + '</button>' : '<span class="muted">—</span>') + '</td>' +
    '<td class="break"><span class="' + (eventClass(e) === 'bad' ? 'error' : '') + '">' + esc(eventText(e)) + '</span></td><td class="small muted nowrap">' + esc(byText(e.By)) + '</td></tr>').join('')
    : '<tr><td colspan="4" class="empty">' + esc(t('ev.empty')) + '</td></tr>');
}

// ===== PC 추가 =====
async function showEnroll() {
  $('#main').innerHTML = '<div id="en-page"><h1>' + esc(t('en.title')) + '</h1><p></p>' +
    // 승인 대기
    '<section class="card" id="en-appr-card"><div class="row"><h2 class="spacer" id="en-appr-title">' + esc(t('appr.title', 0)) + '</h2></div>' +
    '<p class="small muted">' + esc(t('appr.help')) + '</p>' +
    '<div class="toolbar"><label class="field inline"><span>' + esc(t('appr.group')) + '</span><select id="appr-group"></select></label>' +
    '<button type="button" class="primary" data-appr="approve">' + esc(t('appr.approve')) + '</button>' +
    '<button type="button" class="danger" data-appr="reject">' + esc(t('appr.reject')) + '</button><span class="small muted" id="appr-sel"></span></div>' +
    '<div class="table-wrap" id="en-approvals"></div></section><p></p>' +
    '<div class="grid2">' +
    '<div class="card"><h2>' + esc(t('en.step1')) + '</h2><form id="en-form">' +
    '<div class="row"><label class="field"><span>' + esc(t('en.hours')) + '</span><select id="en-hours"><option value="1">' + esc(t('en.h1')) + '</option><option value="24" selected>' + esc(t('en.h24')) + '</option>' +
    '<option value="168">' + esc(t('en.h168')) + '</option><option value="720">' + esc(t('en.h720')) + '</option><option value="0">' + esc(t('en.h0')) + '</option></select></label>' +
    '<label class="field"><span>' + esc(t('en.uses')) + '</span><select id="en-uses"><option value="0">' + esc(t('en.uses.0')) + '</option><option value="1">' + esc(t('en.uses.1')) + '</option><option value="10">' + esc(t('en.uses.10')) + '</option></select></label>' +
    '<label class="field"><span>' + esc(t('en.group')) + '</span><select id="en-group"></select></label></div>' +
    '<p><label class="check"><input type="checkbox" id="en-approval">' + esc(t('en.approval')) + '</label><br><span class="small muted">' + esc(t('en.approval.help')) + '</span></p>' +
    '<label class="field"><span>' + esc(t('en.note')) + '</span><input type="text" id="en-note" maxlength="80"></label>' +
    '<button type="submit" class="primary">' + esc(t('en.create')) + '</button></form>' +
    '<h3>' + esc(t('en.codes')) + '</h3><div class="table-wrap"><table><thead><tr><th>' + esc(t('en.code')) + '</th><th>' + esc(t('en.expires')) + '</th><th>' + esc(t('en.used')) + '</th><th></th></tr></thead><tbody id="en-codes"></tbody></table></div></div>' +
    '<div class="card"><h2>' + esc(t('en.step2')) + '</h2><div id="en-inst"></div></div></div></div>';

  $('#en-form').addEventListener('submit', async e => {
    e.preventDefault();
    await guarded(async () => {
      await api('enroll/create', { Hours: +$('#en-hours').value, MaxUses: +$('#en-uses').value, Note: $('#en-note').value,
        GroupId: $('#en-group').value, RequireApproval: $('#en-approval').checked });
      $('#en-note').value = '';
      await loadEnroll();
    });
  });
  // "폐기할 때까지"를 고르면 이미지용으로 승인 필요를 켜 둠 (끌 수 있음)
  $('#en-hours').addEventListener('change', e => { if (e.target.value === '0') $('#en-approval').checked = true; });
  // 탭 안의 요소에 붙임 (#main에 붙이면 탭을 다시 열 때마다 처리기가 쌓임)
  $('#en-page').addEventListener('click', async e => {
    const rv = e.target.closest('[data-revoke]');
    if (rv && await ask(t('en.revoke.confirm'), t('ask.revoke'), true)) await guarded(async () => {
      await api('enroll/delete', { Id: rv.dataset.revoke });
      await loadEnroll();
      $('#en-form [type=submit]').focus();   // 지운 버튼 대신 "코드 만들기"로
    });
    const cp = e.target.closest('[data-copy]');
    if (cp) {
      const txt = $('#' + cp.dataset.copy).textContent;
      try { await navigator.clipboard.writeText(txt); toast(t('en.copied')); }
      catch (x) { const r = document.createRange(); r.selectNodeContents($('#' + cp.dataset.copy)); const sl = getSelection(); sl.removeAllRanges(); sl.addRange(r); }
    }
    const ab = e.target.closest('[data-appr]');
    if (ab) approveSelected(ab.dataset.appr);
  });
  $('#en-page').addEventListener('change', e => { if (e.target.id === 'en-addr') { S.enAddr = e.target.value; loadEnroll(); } });
  $('#en-approvals').addEventListener('change', e => {
    const c = e.target.closest('[data-apsel]');
    if (c) { if (c.checked) S.apprSel.add(c.dataset.apsel); else S.apprSel.delete(c.dataset.apsel); }
    else if (e.target.id === 'appr-all') { S.apprSel = e.target.checked ? new Set((S.approvals || []).map(a => a.Id)) : new Set(); }
    else return;
    renderApprovals();
  });
  await loadEnroll();
  startTimer(loadEnroll, 5000);
}

async function approveSelected(kind) {
  const ids = Array.from(S.apprSel);
  if (!ids.length) return;
  if (kind === 'reject') {
    if (!(await ask(t('appr.reject.confirm', ids.length), t('ask.reject', ids.length), true))) return;
    await guarded(async () => { const r = await api('enroll/reject', { AgentIds: ids }); toast(t('appr.rejected', r.Count)); });
  } else {
    await guarded(async () => { const r = await api('enroll/approve', { AgentIds: ids, GroupId: $('#appr-group').value }); toast(t('appr.approved', r.Count)); });
  }
  S.apprSel = new Set();
  await loadEnroll();
}

function updateEnrollBadge(n) {
  S.pendingApprovals = n || 0;
  const b = $('#tabs [data-tab="enroll"]');
  if (b) b.textContent = t('tab.enroll') + (S.pendingApprovals ? ' (' + S.pendingApprovals + ')' : '');
}

function renderApprovals() {
  const list = S.approvals || [];
  const ids = new Set(list.map(a => a.Id));
  S.apprSel.forEach(id => { if (!ids.has(id)) S.apprSel.delete(id); });
  $('#en-appr-title').textContent = t('appr.title', list.length);
  const n = S.apprSel.size;
  $('#appr-sel').textContent = n ? t('pcs.sel', n) : '';
  $$('[data-appr]').forEach(b => { b.disabled = n === 0; });
  const nSel = list.filter(a => S.apprSel.has(a.Id)).length;
  renderKeep($('#en-approvals'), list.length ?
    '<table><thead><tr><th class="c"><input type="checkbox" id="appr-all" aria-label="' + esc(t('sel.all')) + '"' + (nSel && nSel === list.length ? ' checked' : '') + '></th>' +
    '<th>' + esc(t('col.name')) + '</th><th>' + esc(t('appr.col.where')) + '</th><th>' + esc(t('appr.col.code')) + '</th><th>' + esc(t('appr.col.when')) + '</th><th>' + esc(t('col.conn')) + '</th></tr></thead><tbody>' +
    list.map(a => '<tr class="' + (S.apprSel.has(a.Id) ? 'sel' : '') + '"><td class="c"><input type="checkbox" data-apsel="' + esc(a.Id) + '"' + (S.apprSel.has(a.Id) ? ' checked' : '') + ' aria-label="' + esc(a.Name) + '"></td>' +
      '<td><div class="stack"><strong>' + esc(a.Name) + '</strong><span class="small muted">' + esc([a.OsName, a.User].filter(Boolean).join(' · ')) + '</span>' +
      '<span class="small muted mono">' + esc((a.Macs || []).length ? t('appr.mac', a.Macs.join(', ')) : t('appr.machine', String(a.MachineId || '').substring(0, 8))) + '</span></div></td>' +
      '<td><div class="stack"><span class="mono">' + esc(a.Ip || '—') + '</span><span class="small muted">' + esc(a.GroupPath ? t('appr.into', a.GroupPath) : t('grp.none')) + '</span></div></td>' +
      '<td class="small">' + esc(a.CodeNote || '—') + '</td><td class="nowrap">' + esc(fmtTime(a.Enrolled)) + '</td>' +
      '<td>' + connCell(a, S.enrollNow) + '</td></tr>').join('') + '</tbody></table>'
    : '<p class="empty">' + esc(t('appr.none')) + '</p>');
}

async function loadEnroll() {
  let r, ov;
  try { [r, ov] = await Promise.all([api('enroll'), api('overview')]); } catch (e) { return; }
  if (!$('#en-codes')) return;
  S.ov = ov;
  S.enrollNow = r.Now;
  S.approvals = r.Approvals || [];
  updateEnrollBadge(S.approvals.length);
  // 그룹 고르기 (포커스 중이면 건드리지 않음)
  const gsel = $('#en-group'), asel = $('#appr-group');
  if (gsel && document.activeElement !== gsel) { const v = gsel.value; gsel.innerHTML = '<option value="">' + esc(t('grp.none')) + '</option>' + groupOptions(null); gsel.value = v; }
  if (asel && document.activeElement !== asel) { const v = asel.value; asel.innerHTML = '<option value="">' + esc(t('appr.group.keep')) + '</option><option value="~">' + esc(t('grp.none')) + '</option>' + groupOptions(null); asel.value = v; }
  renderApprovals();

  renderKeep($('#en-codes'), r.Codes.length ? r.Codes.map(c =>
    '<tr><td><span class="bigcode">' + esc(c.Code) + '</span>' + (c.Note ? '<br><span class="small muted">' + esc(c.Note) + '</span>' : '') +
    '<div class="row tags">' + (c.RequireApproval ? '<span class="badge warn">' + esc(t('en.tag.approval')) + '</span>' : '') +
    (c.Group ? '<span class="badge">' + esc(t('en.tag.group', c.Group)) + '</span>' : '') + '</div></td>' +
    '<td class="nowrap">' + esc(c.Never ? t('en.h0') : fmtTime(c.Expires)) + '<br><span class="badge ' + (c.Active ? 'ok' : '') + '">' + esc(t(c.Active ? 'en.active' : 'en.inactive')) + '</span></td>' +
    '<td>' + c.Uses + (c.MaxUses ? ' / ' + c.MaxUses : '') + '</td>' +
    '<td><button type="button" class="danger" data-revoke="' + esc(c.Code) + '" aria-label="' + esc(t('en.revoke.n', c.Code)) + '">' + esc(t('en.revoke')) + '</button></td></tr>').join('')
    : '<tr><td colspan="4" class="empty">' + esc(t('en.none')) + '</td></tr>');

  const active = r.Codes.find(c => c.Active);
  // 이미지용: 폐기할 때까지·승인 필요 코드를 먼저
  const imageCode = r.Codes.find(c => c.Active && c.Never && c.RequireApproval) || r.Codes.find(c => c.Active && c.RequireApproval) || r.Codes.find(c => c.Active && c.Never);
  const addrs = r.Addresses.length ? r.Addresses.slice() : [location.hostname + ':' + r.Port];
  if (r.Discovery) addrs.push('auto');
  const addr = addrs.includes(S.enAddr) ? S.enAddr : addrs[0];
  let h = '<p class="small muted">' + esc(t('en.what', r.Port, r.DiscoveryPort)) + '</p>' +
    '<label class="field"><span>' + esc(t('en.addr')) + '</span><select id="en-addr">' +
    addrs.map(a => '<option value="' + esc(a) + '"' + (a === addr ? ' selected' : '') + '>' + esc(a === 'auto' ? t('en.addr.auto') : a) + '</option>').join('') +
    '</select></label><p class="small muted">' + esc(t('en.addr.help')) + '</p>';
  if (r.AgentDownload) h += '<p><a class="btn" href="/download/PolicyDrop.Agent.exe" download>' + esc(t('en.dl')) + '</a></p><p class="small muted">' + esc(t('en.sha')) + ': <span class="mono break">' + esc(r.AgentSha256 || '') + '</span></p>';
  else h += '<p class="note">' + esc(t('en.dl.none')) + '</p>';
  const setupUrl = (c, img) => '/api/ui/enroll/installer?code=' + encodeURIComponent(c.Code) + '&server=' + encodeURIComponent(addr) + (img ? '&image=1' : '');
  if (active) {
    h += '<h3>' + esc(t('en.one')) + '</h3>';
    if (r.AgentDownload) h += '<p><a class="btn primary" href="' + esc(setupUrl(active)) + '" download>' + esc(t('en.setup', active.Code)) + '</a></p>' +
      '<p class="small muted">' + esc(t('en.setup.help')) + ' ' + esc(t('en.setup.fw')) + '</p>' + (active.RequireApproval ? '' : '<p class="note small">' + esc(t('en.setup.warn')) + '</p>');
    h += '<p>' + esc(t('en.inst')) + '</p><div class="codebox"><pre id="cmd1">PolicyDrop.Agent.exe --install --server ' + esc(addr) + ' --code ' + esc(active.Code) + '</pre><button type="button" data-copy="cmd1">' + esc(t('en.copy')) + '</button></div>';
    if (r.Discovery) h += '<p>' + esc(t('en.inst.auto')) + '</p><div class="codebox"><pre id="cmd2">PolicyDrop.Agent.exe --install --code ' + esc(active.Code) + '</pre><button type="button" data-copy="cmd2">' + esc(t('en.copy')) + '</button></div>';
  } else h += '<p class="muted">' + esc(t('en.inst.nocode')) + '</p>';
  // 이미지 배포
  h += '<h3>' + esc(t('img.title')) + '</h3><ol class="small">' + ['img.step1', 'img.step2', 'img.step3', 'img.step4'].map(k => '<li>' + esc(t(k)) + '</li>').join('') + '</ol>';
  if (imageCode && r.AgentDownload) h += '<p><a class="btn" href="' + esc(setupUrl(imageCode, true)) + '" download>' + esc(t('img.setup', imageCode.Code)) + '</a></p>';
  if (imageCode) h += '<div class="codebox"><pre id="cmd3">PolicyDrop.Agent.exe --install --image --server ' + esc(addr) + ' --code ' + esc(imageCode.Code) + '</pre><button type="button" data-copy="cmd3">' + esc(t('en.copy')) + '</button></div>' +
    (imageCode.RequireApproval ? '' : '<p class="note small">' + esc(t('img.noapproval')) + '</p>');
  else h += '<p class="muted small">' + esc(t('img.nocode')) + '</p>';
  h += '<p class="note small">' + esc(t('img.warn')) + '</p>';
  h += '<p class="small muted">' + esc(t('en.notes')) + '</p>';
  renderKeep($('#en-inst'), h);
}

function fmtMB(n) { return n >= 1073741824 ? (n / 1073741824).toFixed(1) + ' GB' : (n / 1048576).toFixed(1) + ' MB'; }

// ===== 설정 =====
async function showSettings() {
  await guarded(async () => {
    const [s, audit] = await Promise.all([api('settings'), api('audit')]);
    $('#main').innerHTML = '<h1>' + esc(t('set.title')) + '</h1><p></p><div class="grid2">' +
      '<div class="card"><h2>' + esc(t('set.server')) + '</h2><dl class="kv">' +
      kv('set.host', esc(s.Host)) + kv('set.addr', esc(s.Addresses.join(', ') || '—')) + kv('set.port', 'TCP ' + esc(s.Port)) + kv('set.udp', 'UDP ' + esc(s.DiscoveryPort)) +
      kv('set.data', '<span class="mono break">' + esc(s.DataDir) + '</span>') + kv('set.version', esc(s.Version)) + '</dl>' +
      '<h3>' + esc(t('set.access')) + '</h3><form id="set-form">' +
      '<p><label class="check"><input type="checkbox" id="set-remote"' + (s.AllowRemoteDashboard ? ' checked' : '') + '>' + esc(t('set.remote')) + '</label></p>' +
      '<p class="note small">' + esc(t('set.remote.warn')) + '</p>' +
      '<p><label class="check"><input type="checkbox" id="set-disc"' + (s.Discovery ? ' checked' : '') + '>' + esc(t('set.disc')) + '</label></p>' +
      '<label class="field"><span>' + esc(t('set.keep')) + '</span><input type="number" id="set-keep" min="1" max="3650" step="1" required value="' + esc(s.EventRetentionDays) + '"></label>' +
      '<p class="small muted">' + esc(t('set.keep.help', fmtMB(s.EventBytes))) + '</p>' +
      '<label class="field"><span>' + esc(t('set.cap')) + '</span><input type="number" id="set-cap" min="0" max="100000" step="1" required value="' + esc(s.EventMaxGB) + '"></label>' +
      '<p class="small muted">' + esc(t('set.cap.help')) + '</p>' +
      '<button type="submit" class="primary">' + esc(t('set.save.all')) + '</button></form></div>' +
      '<div class="card"><h2>' + esc(t('set.pw')) + '</h2><form id="pw-form">' +
      '<label class="field"><span>' + esc(t('set.pw.old')) + '</span><input type="password" id="pw-old" autocomplete="current-password" required></label>' +
      '<label class="field"><span>' + esc(t('set.pw.new')) + '</span><input type="password" id="pw-new" autocomplete="new-password" required minlength="8"></label>' +
      '<label class="field"><span>' + esc(t('setup.pw2')) + '</span><input type="password" id="pw-new2" autocomplete="new-password" required minlength="8"></label>' +
      '<p class="error" id="pw-err" role="alert"></p><button type="submit">' + esc(t('set.pw.go')) + '</button></form><p class="small muted">' + esc(t('set.pw.reset')) + '</p></div></div>' +
      '<p></p><div class="card"><h2>' + esc(t('set.la')) + ' <span class="badge ' + (s.LocalAdminSet ? 'ok' : '') + '">' + esc(t(s.LocalAdminSet ? 'set.la.on' : 'set.la.off')) + '</span></h2>' +
      '<p class="small muted">' + esc(t('set.la.help', 30)) + '</p><form id="la-form">' +
      '<label class="field"><span>' + esc(t('set.la.new')) + '</span><input type="password" id="la-new" autocomplete="new-password" minlength="8"></label>' +
      '<label class="field"><span>' + esc(t('setup.pw2')) + '</span><input type="password" id="la-new2" autocomplete="new-password" minlength="8"></label>' +
      '<p class="error" id="la-err" role="alert"></p><p class="note small">' + esc(t('set.la.warn')) + '</p>' +
      '<div class="row"><button type="submit" class="primary">' + esc(t('set.la.save')) + '</button>' +
      (s.LocalAdminSet ? '<button type="button" class="danger" id="la-clear">' + esc(t('set.la.clear')) + '</button>' : '') + '</div></form></div>' +
      // 백업 (서버 PC에서만)
      '<p></p><div class="card"><h2>' + esc(t('set.bk')) + '</h2><p class="small muted">' + esc(t('set.bk.help')) + '</p>' +
      (s.Local
        ? '<form id="bk-form"><label class="field"><span>' + esc(t('set.bk.dir')) + '</span><input type="text" id="bk-dir" class="mono" placeholder="D:\\Backup" required value="' + esc(localStorage.getItem('pd.backupDir') || '') + '"></label>' +
          '<p class="error" id="bk-err" role="alert"></p><p class="note small">' + esc(t('set.bk.warn')) + '</p>' +
          '<button type="submit" class="primary">' + esc(t('set.bk.go')) + '</button></form>'
        : '<p class="note small">' + esc(t('set.bk.remote')) + '</p>') + '</div>' +
      '<p></p><div class="grid2">' +
      // 서버 주소 알리기
      '<div class="card"><h2>' + esc(t('set.addrs')) + '</h2><form id="addr-form">' +
      '<label class="field"><span>' + esc(t('set.agentip')) + '</span><select id="set-agentip"><option value="">' + esc(t('set.agentip.all')) + '</option>' +
      (s.AgentIp && !s.Addresses.includes(s.AgentIp) ? '<option value="' + esc(s.AgentIp) + '" selected>' + esc(t('set.agentip.gone', s.AgentIp)) + '</option>' : '') +
      s.Addresses.map(a => '<option value="' + esc(a) + '"' + (a === s.AgentIp ? ' selected' : '') + '>' + esc(a) + '</option>').join('') + '</select></label>' +
      '<p class="small muted">' + esc(t('set.agentip.help')) + '</p>' +
      '<p class="small muted">' + esc(t('set.addrs.help')) + '</p>' +
      '<label class="field"><span>' + esc(t('set.addrs.extra')) + '</span><textarea id="set-addrs" rows="3" class="mono" placeholder="192.168.0.20&#10;pd-server.school.local">' + esc((s.ExtraAddrs || []).join('\n')) + '</textarea></label>' +
      '<p><label class="check"><input type="checkbox" id="set-autoaddr"' + (s.AutoAddrs ? ' checked' : '') + '>' + esc(t('set.addrs.auto')) + '</label></p>' +
      '<p class="small">' + esc(t('set.addrs.now')) + '</p><ul class="small mono">' + (s.Advertised || []).map(a => '<li>' + esc(a) + '</li>').join('') + '</ul>' +
      '<p><span class="badge ' + (s.AgentsTotal && s.AgentsWithAddrs === s.AgentsTotal ? 'ok' : 'warn') + '">' + esc(t('set.addrs.got', s.AgentsWithAddrs, s.AgentsTotal)) + '</span></p>' +
      '<details class="small"><summary>' + esc(t('set.addrs.howto')) + '</summary><ol>' +
      ['set.addrs.step1', 'set.addrs.step2', 'set.addrs.step3', 'set.addrs.step4'].map(k => '<li>' + esc(t(k)) + '</li>').join('') + '</ol></details>' +
      '<p></p><button type="submit" class="primary">' + esc(t('set.save.all')) + '</button></form></div>' +
      // 자동 업데이트
      '<div class="card"><h2>' + esc(t('set.upd')) + '</h2><form id="upd-form">' +
      (s.Package
        ? '<dl class="kv">' + kv('set.upd.ver', esc(s.Package.Version)) + kv('set.upd.sha', '<span class="mono small break">' + esc(s.Package.Sha256) + '</span>') + '</dl>' +
          '<p><span class="badge ' + (s.AgentsUpToDate === s.AgentsTotal ? 'ok' : 'warn') + '">' + esc(t('set.upd.uptodate', s.AgentsUpToDate, s.AgentsTotal)) + '</span></p>'
        : '<p class="note small">' + esc(t('en.dl.none')) + '</p>') +
      '<p><label class="check"><input type="checkbox" id="set-autoupd"' + (s.AutoUpdate ? ' checked' : '') + '>' + esc(t('set.upd.auto')) + '</label></p>' +
      '<p class="small muted">' + esc(t('set.upd.help')) + '</p>' +
      '<p class="note small">' + esc(t('set.upd.warn')) + '</p>' +
      '<button type="submit" class="primary">' + esc(t('set.save.all')) + '</button></form></div></div><p></p>' +
      '<div class="card"><h2>' + esc(t('set.audit')) + '</h2><div class="table-wrap"><table><thead><tr><th>' + esc(t('col.time')) + '</th><th>' + esc(t('set.audit.ip')) + '</th><th>' + esc(t('set.audit.action')) + '</th><th>' + esc(t('set.audit.detail')) + '</th></tr></thead><tbody>' +
      (audit.length ? audit.map(a => '<tr><td class="nowrap">' + esc(fmtTime(a.Time)) + '</td><td class="mono small">' + esc(a.Ip) + '</td><td class="nowrap">' + esc(auditText(a.Action)) + '</td><td class="break small">' + esc(a.Detail || '') + '</td></tr>').join('') : '<tr><td colspan="4" class="empty">—</td></tr>') +
      '</tbody></table></div></div>';
    // 설정은 한 번에 저장 (세 양식 어디서 저장해도 같은 값을 모두 보냄)
    const saveAll = async e => {
      e.preventDefault();
      const formId = e.currentTarget.id;
      const keep = parseInt($('#set-keep').value, 10);
      if (!(keep >= 1 && keep <= 3650)) { toast(t('err.set.keep'), true); $('#set-keep').focus(); return; }
      if (keep < s.EventRetentionDays && !(await ask(t('set.keep.cut', keep), t('set.save.all'), true))) return;
      const cap = parseInt($('#set-cap').value, 10);
      if (!(cap >= 0 && cap <= 100000)) { toast(t('err.set.cap'), true); $('#set-cap').focus(); return; }
      if (cap > 0 && (s.EventMaxGB === 0 || cap < s.EventMaxGB) && cap * 1073741824 < s.EventBytes && !(await ask(t('set.cap.cut', cap), t('set.save.all'), true))) return;
      await guarded(async () => {
        await api('settings', {
          AllowRemoteDashboard: $('#set-remote').checked, Discovery: $('#set-disc').checked,
          ExtraAddrs: $('#set-addrs').value.split(/[\s,]+/).map(x => x.trim()).filter(Boolean), AutoAddrs: $('#set-autoaddr').checked,
          AutoUpdate: $('#set-autoupd').checked, AgentIp: $('#set-agentip').value, EventRetentionDays: keep, EventMaxGB: cap,
        });
        toast(t('saved'));
        await showSettings();
        const sb = $('#' + formId + ' [type=submit]');   // 다시 그린 뒤 누른 저장 버튼으로
        if (sb) sb.focus();
      });
    };
    ['#set-form', '#addr-form', '#upd-form'].forEach(f => $(f).addEventListener('submit', saveAll));
    $('#la-form').addEventListener('submit', async e => {
      e.preventDefault();
      const box = $('#la-err'), a = $('#la-new'), b = $('#la-new2');
      box.textContent = '';
      [a, b].forEach(i => { i.removeAttribute('aria-invalid'); i.removeAttribute('aria-describedby'); });
      const fail = (msg, input) => { box.textContent = msg; input.setAttribute('aria-invalid', 'true'); input.setAttribute('aria-describedby', 'la-err'); input.focus(); };
      if (a.value.length < 8) { fail(t('err.localadmin.short'), a); return; }
      if (a.value !== b.value) { fail(t('setup.mismatch'), b); return; }
      try { await api('localadmin', { Password: a.value }); toast(t('set.la.saved')); await showSettings(); }
      catch (x) { if (x.code !== 'login') fail(errMsg(x), a); }
    });
    if ($('#bk-form')) $('#bk-form').addEventListener('submit', async e => {
      e.preventDefault();
      const box = $('#bk-err'), dir = $('#bk-dir'), btn = $('#bk-form [type=submit]');
      box.textContent = '';
      dir.removeAttribute('aria-invalid'); dir.removeAttribute('aria-describedby');
      btn.disabled = true;
      try {
        const r = await api('backup', { Folder: dir.value.trim() });
        localStorage.setItem('pd.backupDir', dir.value.trim());
        toast(t('set.bk.done', r.Path));
        await showSettings();
      } catch (x) {
        if (x.code === 'login') return;
        const detail = x.code && x.code.indexOf('|') > 0 ? ' (' + x.code.slice(x.code.indexOf('|') + 1) + ')' : '';
        box.textContent = errMsg(x) + detail;
        dir.setAttribute('aria-invalid', 'true'); dir.setAttribute('aria-describedby', 'bk-err'); dir.focus();
        btn.disabled = false;
      }
    });
    if ($('#la-clear')) $('#la-clear').addEventListener('click', async () => {
      if (!(await ask(t('set.la.clear') + '?', t('set.la.clear'), true))) return;
      await guarded(async () => { await api('localadmin', { Password: '' }); toast(t('set.la.cleared')); await showSettings(); });
    });
    $('#pw-form').addEventListener('submit', async e => {
      e.preventDefault();
      const box = $('#pw-err');
      box.textContent = '';
      $$('#pw-form input').forEach(i => { i.removeAttribute('aria-invalid'); i.removeAttribute('aria-describedby'); });
      const fail = (msg, input) => { box.textContent = msg; input.setAttribute('aria-invalid', 'true'); input.setAttribute('aria-describedby', 'pw-err'); input.focus(); };
      if ($('#pw-new').value !== $('#pw-new2').value) { fail(t('setup.mismatch'), $('#pw-new2')); return; }
      try {
        const r = await api('password', { Old: $('#pw-old').value, New: $('#pw-new').value });
        S.csrf = r.Csrf;
        toast(t('set.pw.done'));
        $('#pw-form').reset();
      } catch (x) {
        if (x.code === 'login') return;
        fail(errMsg(x), String(x.code).indexOf('login.') === 0 ? $('#pw-old') : $('#pw-new'));
      }
    });
  });
}

boot();
