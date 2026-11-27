# windows-dump-analysis

**English** · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

[![hygiene](https://github.com/yanxijian/windows-dump-analysis/actions/workflows/hygiene.yml/badge.svg)](https://github.com/yanxijian/windows-dump-analysis/actions/workflows/hygiene.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078d4.svg)](#)
[![DSH skill](https://img.shields.io/badge/DeepSeek%20Harness-skill-6a5acd.svg)](#)

A [DeepSeek Harness](https://github.com/deepseek-ai) skill that analyses Windows user-mode crash dumps of **native C++ and Qt** applications with nothing but `cdb.exe`.

No debugger GUI. No MCP bridge. No .NET/CLR/SOS tooling. Every step is a bounded command chain such as

```powershell
cdb.exe -z app.dmp -y "<pdbs>;SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols" -lines -logo out.txt -c ".ecxr;kn 20;q"
```

## What it covers

| Scenario | Typical question | Entry points |
|---|---|---|
| **Crash** | Access violation, heap corruption (`0xC0000374`), cross-thread UI access, dangling `QObject`, `deleteLater` ordering | `.ecxr`, `kn`/`kP`, `dv`, `!heap -x`, `!heap -p -a`, vtable → class name |
| **Hang / deadlock** | UI frozen, CPU spinning, lock cycle, `SendMessage` deadlock | `!analyze -v -hang`, `~*k`, `!runaway`, `!cs -l -o`, `!locks`, thread clustering |
| **Memory & handle leak** | Heap growth, 200k live objects, file/handle exhaustion, Qt cache growth | `!address -summary`, `!heap -s`, `!heap -stat`, `!heap -hl`, `s -q`, `!heap -l`, `!handle 0 f` |

Extras that matter in practice:

- **Source verification is mandatory** — a stack frame line number is treated as a lead, not a conclusion; the agent must open the local source file around that line before claiming a root cause.
- **Minidump branch** — when the dump carries no heap structures, the skill switches to `!address -summary` + thread-stack clustering and prints concrete full-dump capture parameters (`.dump /ma`, `procdump -ma`, WER `LocalDumps`).
- **Bounded output by construction** — anything that can print thousands of lines is redirected to a temporary log, filtered, and deleted afterwards. `scripts/cdb-chain.ps1` enforces this mechanically (`-MaxLines`, auto-cleanup, one-line errors).
- **Evidence ladder and conclusion tiers** — `!analyze -v` buckets and `MODULE_NAME` are routing hints only; every conclusion names the violated invariant, its evidence, and its tier (diagnosis-only / candidate-fix / confirmed-fix).

## Install

The repository root **is** the skill bundle, so the simplest install is a clone straight into the skills root:

```powershell
git clone <this-repo-url> "$env:USERPROFILE\.dsh\skills\windows-dump-analysis"
```

Alternatively copy `SKILL.md` and `scripts\` into
`%USERPROFILE%\.dsh\skills\windows-dump-analysis\`, or add the repository root through the
`customSkillDirs` setting of `@deepseek-ai/dsh-skill-filesystem`.
The skill appears in the catalog immediately; no restart is needed.

Requirements:

- Windows 10/11 with either the Windows SDK **Debugging Tools for Windows**
  (`...\Windows Kits\10\Debuggers\<arch>\cdb.exe`), or the Store WinDbg package, which
  provides `cdbX64.exe` / `cdbX86.exe`. The helper script probes SDK paths, `cdb*.exe` on
  `PATH`, and the Store package; `-Arch x86` selects the 32-bit debugger. A `Debuggers\x64`
  folder that only contains `dbghelp.dll` and friends is the redist, not the debugger.
- PowerShell 5.1 or later for the helper script.
- Matching PDBs for your own binaries. Qt ships no private PDBs; line-level Qt frames need a
  locally built Qt.

## Using the helper script

```powershell
$sc = "$env:USERPROFILE\.dsh\skills\windows-dump-analysis\scripts\cdb-chain.ps1"
$sym = 'C:\build\bin;SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols'

powershell -NoProfile -File $sc -List
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain crash
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain cluster
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain heapstat -Heap 00000228cfc70000
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain instances -Symbol MyApp!Session -Range "00000228cfc70000 L?0x02100000"
```

Chains: `info` `crash` `frames` `threads` `cluster` `heap` `heapstat` `leak` `handles` `sources` `instances` `custom`.

## Validated against real dumps

`tests/dumptest.cpp` builds a fixture program with three modes (crash / deadlock / leak) and
`tests/run-tests.ps1` regenerates real dumps and runs every chain as a regression test.
Everything below was measured on Windows 10 19045, cdb **10.0.28000.2957**, MSVC 18, Qt 6.8.4:

| Measurement | Result |
|---|---|
| Full dump of a 200k-object leak | 37 MB; `!heap -l` reports `200027 potential unreachable blocks` in 258–346 s |
| `s -q` vtable scan over a 33 MB heap | 200,000 instances in ~4 s |
| `!handle 0 f` on a `.dump /ma` dump | works (306 `File`, 40 `Thread` matched the fixture) |
| `QObject` layout | `sizeof(QObject)==16`, `d_ptr` at +8, `QObjectData` `q_ptr`/`parent`/`children` at +8/+0x10/+0x18 |

Behaviour that differs from older documentation and is encoded here:

| Topic | Reality on cdb 10.0.28000 |
|---|---|
| `!heap -flt s <size>` | removed; prints `HEAPEXT: !heap invalid option flag` |
| Frame numbers | only `kn` prints them; `kP` does not, and `knP` is a syntax error |
| `!heap -l` wording | `N potential unreachable blocks were detected.` (no `busy extra`, no "leaks detected") |
| `!heap -s` columns | `Reserv/Commit/Virt/Free/...` — there is no `Busy` column |
| `~*k` thread headers | the current thread is marked `#  3  Id: ...` |
| `!cs -l -o` | works on dumps and prints `OwningThread DbgId = ~2s` |

## Regression lab

[`windows-dump-lab`](https://github.com/yanxijian/windows-dump-lab) is the companion fault-injection
repository: a C++17 + Qt harness with 30 selectable failures (null and wild pointers, use-after-free,
heap and stack overruns, Qt lifetime bugs, deadlocks, hangs, and heap/GDI/handle/thread leaks). It
builds real dumps next to their matching PDBs and ships `expected_answers.json`, so the chains in this
skill can be regression tested end to end. Clone it as a sibling (`../windows-dump-lab`);
`scripts/verify_with_skill.ps1` in that repository locates this one automatically.

## Repository layout

```
SKILL.md                  entry: boundaries, environment, output rules, chains (loaded by DSH)
references/*.md           scenario manuals: crash, hang-deadlock, leak, method, report, cheatsheet
scripts/cdb-chain.ps1     bounded CDB chain runner (12 chains, -Arch x64|x86)
tests/dumptest.cpp        fixture: crash / deadlock / leak modes
tests/run-tests.ps1       builds the fixture, captures dumps, runs every chain
```

## Limitations

Out of scope by design: .NET/CLR managed dumps, kernel bugchecks, WinUI/XAML analysis.
Page heap (`!heap -p -a`), `!heap -triage`, 32-bit and ARM64 dumps, and TTD recordings were not
exercised by the test harness; the skill states how to reach for them and what evidence each one
must produce.

## License

[MIT](LICENSE)
