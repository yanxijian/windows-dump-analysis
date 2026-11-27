# windows-dump-analysis

**í•œêµ­ì–´** Â· [English](README.md) Â· [ç®€ä½“ä¸­æ–‡](README.zh-CN.md) Â· [æ—¥æœ¬èªž](README.ja.md)

[![hygiene](https://github.com/yanxijian/windows-dump-analysis/actions/workflows/hygiene.yml/badge.svg)](https://github.com/yanxijian/windows-dump-analysis/actions/workflows/hygiene.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078d4.svg)](#)
[![DSH skill](https://img.shields.io/badge/DeepSeek%20Harness-skill-6a5acd.svg)](#)

<!-- translated-from: README.md sha256:cf56fab9a9a3 -->

**네이티브 C++ 및 Qt** 애플리케이션의 Windows 사용자 모드 덤프를 `cdb.exe` 만으로 분석하는
[DeepSeek Harness](https://github.com/deepseek-ai) 스킬입니다.

디버거 GUI도, MCP 브리지도, .NET/CLR/SOS 도구도 사용하지 않습니다. 모든 단계는 다음과 같은
경계가 정해진 명령 체인입니다.

```powershell
cdb.exe -z app.dmp -y "<pdbs>;SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols" -lines -logo out.txt -c ".ecxr;kn 20;q"
```

## 다루는 시나리오

| 시나리오 | 전형적인 질문 | 주요 진입점 |
|---|---|---|
| **크래시** | 액세스 위반, 힙 손상(`0xC0000374`), 다른 스레드에서 UI 조작, `QObject` 댕글링, `deleteLater` 순서 | `.ecxr`, `kn`/`kP`, `dv`, `!heap -x`, `!heap -p -a`, vftable → 클래스 이름 |
| **멈춤 / 교착** | UI 무응답, CPU 100%, 락 순환, `SendMessage` 교착 | `!analyze -v -hang`, `~*k`, `!runaway`, `!cs -l -o`, `!locks`, 스레드 클러스터링 |
| **메모리·핸들 누수** | 힙 증가, 20만 객체 상주, 핸들 고갈, Qt 캐시 팽창 | `!address -summary`, `!heap -s`, `!heap -stat`, `!heap -hl`, `s -q`, `!heap -l`, `!handle 0 f` |

실무에서 중요한 규칙:

- **소스 확인은 필수** — 스택의 줄 번호는 단서일 뿐 결론이 아닙니다. 근본 원인을 말하기 전에 로컬 소스의 해당 줄 주변을 읽도록 강제합니다.
- **미니덤프 분기** — 힙 구조가 없는 덤프에서는 `!address -summary` 와 전체 스레드 스택 클러스터링으로 전환하고, 전체 덤프 수집 파라미터(`.dump /ma`, `procdump -ma`, WER `LocalDumps`)를 구체적으로 제시합니다.
- **출력은 구조적으로 유한** — 수천 줄이 나올 수 있는 명령은 반드시 임시 로그로 저장한 뒤 필터링하고 마지막에 삭제합니다. `scripts/cdb-chain.ps1` 이 `-MaxLines` 와 자동 정리로 이 규칙을 기계적으로 보장합니다.
- **증거 사다리와 결론 등급** — `!analyze -v` 의 버킷 이름과 `MODULE_NAME` 은 후보를 좁히는 데만 쓰고, 결론에는 위반된 불변식·증거·등급(진단만 / 수정 후보 / 수정 확인)을 반드시 적습니다.

## 설치

저장소 루트가 곧 스킬 번들이므로 skills 루트로 바로 클론하는 것이 가장 간단합니다.

```powershell
git clone <this-repo-url> "$env:USERPROFILE\.dsh\skills\windows-dump-analysis"
```

`SKILL.md` 와 `scripts\` 를
`%USERPROFILE%\.dsh\skills\windows-dump-analysis\` 로 복사하거나,
`@deepseek-ai/dsh-skill-filesystem` 의 `customSkillDirs` 에 저장소 루트를 추가해도 됩니다.
스킬은 재시작 없이 카탈로그에 나타납니다.

사전 조건:

- Windows 10/11 과 Windows SDK 의 **Debugging Tools for Windows**
  (`C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe`). `dbghelp.dll` 등만 있는
  `Debuggers\x64` 는 redist 이며 디버거가 아닙니다.
- PowerShell 5.1 이상(보조 스크립트용).
- 자체 바이너리의 일치하는 PDB. Qt 공식 설치본은 전용 심볼을 포함하지 않으므로, Qt 줄 번호
  수준의 스택을 보려면 로컬에서 빌드한 Qt 가 필요합니다.

## 보조 스크립트

```powershell
$sc = "$env:USERPROFILE\.dsh\skills\windows-dump-analysis\scripts\cdb-chain.ps1"
$sym = 'C:\build\bin;SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols'

powershell -NoProfile -File $sc -List
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain crash
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain cluster
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain heapstat -Heap 00000228cfc70000
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain instances -Symbol MyApp!Session -Range "00000228cfc70000 L?0x02100000"
```

체인: `info` `crash` `frames` `threads` `cluster` `heap` `heapstat` `leak` `handles` `sources` `instances` `custom`.

## 실제 덤프로 검증

`tests/dumptest.cpp` 는 크래시 / 교착 / 누수 세 가지 모드를 가진 픽스처이고,
`tests/run-tests.ps1` 이 실제 덤프를 다시 만들어 모든 체인을 회귀 테스트로 실행합니다.
아래 수치는 Windows 10 19045, cdb **10.0.28000.2957**, MSVC 18, Qt 6.8.4 환경의 실측입니다.

| 측정 항목 | 결과 |
|---|---|
| 20만 객체 누수(전체 덤프) | 37 MB. `!heap -l` 이 `200027 potential unreachable blocks` 를 258~346초에 보고 |
| 33 MB 힙 범위의 `s -q` vftable 스캔 | 20만 인스턴스를 약 4초 |
| `.dump /ma` 에 대한 `!handle 0 f` | 사용 가능(`File` 306, `Thread` 40 이 픽스처와 일치) |
| `QObject` 레이아웃 | `sizeof(QObject)==16`, `d_ptr` 은 +8, `QObjectData` 의 `q_ptr`/`parent`/`children` 은 +8/+0x10/+0x18 |

오래된 문서와 다른 동작(이 스킬은 실측에 맞춰 기술):

| 항목 | cdb 10.0.28000 의 실제 |
|---|---|
| `!heap -flt s <size>` | 제거됨. `HEAPEXT: !heap invalid option flag` 만 출력 |
| 프레임 번호 | `kn` 만 표시. `kP` 는 표시하지 않고 `knP` 는 문법 오류 |
| `!heap -l` 문구 | `N potential unreachable blocks were detected.` (`busy extra` 도 "leaks detected" 도 아님) |
| `!heap -s` 열 | `Reserv/Commit/Virt/Free/...` 이며 `Busy` 열은 없음 |
| `~*k` 스레드 머리글 | 현재 스레드는 `#  3  Id: ...` 로 표시 |
| `!cs -l -o` | 덤프에서도 동작하며 `OwningThread DbgId = ~2s` 를 바로 출력 |

## 회귀 실험장

[`windows-dump-lab`](https://github.com/yanxijian/windows-dump-lab) 는 짝을 이루는 오류 주입 저장소입니다. 30개의 선택 가능한 장애(null·미초기화 포인터, UAF, 힙과 스택 넘어 쓰기, Qt 수명 문제, 교착, 멈춤, 힙/GDI/핸들/스레드 누수)를 가진 C++17 + Qt 실험장으로, 일치하는 PDB와 함께 실제 덤프를 만들고 `expected_answers.json` 을 함께 제공합니다. 따라서 이 스킬의 체인을 엔드투엔드로 회귀 테스트할 수 있습니다. 형제 디렉터리(`../windows-dump-lab`)로 클론하면 그 저장소의 `scripts/verify_with_skill.ps1` 이 이 저장소를 자동으로 찾습니다.

## 저장소 구조

```
SKILL.md                  스킬 본문(DeepSeek Harness 가 로드)
scripts/cdb-chain.ps1     유한 CDB 체인 실행기(12개 체인)
tests/dumptest.cpp        픽스처: 크래시 / 교착 / 누수
tests/run-tests.ps1       픽스처 빌드, 덤프 수집, 전체 체인 실행
```

## 제한

설계상 범위 밖: .NET/CLR 관리 덤프, 커널 bugcheck, WinUI/XAML 분석.
Page heap(`!heap -p -a`), `!heap -triage`, 32비트·ARM64 덤프, TTD 기록은 테스트로
검증하지 않았습니다. 스킬에 각 항목의 전제와 확보해야 할 증거를 적어 두었습니다.

## 라이선스

[MIT](LICENSE)
