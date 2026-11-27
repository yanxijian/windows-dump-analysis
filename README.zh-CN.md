# windows-dump-analysis

**ç®€ä½“ä¸­æ–‡** Â· [English](README.md) Â· [æ—¥æœ¬èªž](README.ja.md) Â· [í•œêµ­ì–´](README.ko.md)

[![hygiene](https://github.com/yanxijian/windows-dump-analysis/actions/workflows/hygiene.yml/badge.svg)](https://github.com/yanxijian/windows-dump-analysis/actions/workflows/hygiene.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078d4.svg)](#)
[![DSH skill](https://img.shields.io/badge/DeepSeek%20Harness-skill-6a5acd.svg)](#)

<!-- translated-from: README.md sha256:cf56fab9a9a3 -->

一个用于分析 Windows 用户态崩溃转储（dump）的 [DeepSeek Harness](https://github.com/deepseek-ai) 技能，面向**原生 C++ 与 Qt** 程序，只依赖 `cdb.exe`。

不启动调试器 GUI，不接 MCP 桥，不碰 .NET/CLR/SOS。每一步都是一条有界命令链：

```powershell
cdb.exe -z app.dmp -y "<pdbs>;SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols" -lines -logo out.txt -c ".ecxr;kn 20;q"
```

## 覆盖场景

| 场景 | 典型问题 | 主要入口 |
|---|---|---|
| **崩溃** | 访问冲突、堆损坏（`0xC0000374`）、跨线程操作 UI、`QObject` 悬空、`deleteLater` 时序 | `.ecxr`、`kn`/`kP`、`dv`、`!heap -x`、`!heap -p -a`、vftable → 类名 |
| **卡死 / 死锁** | 界面不响应、CPU 打满、锁环、`SendMessage` 死锁 | `!analyze -v -hang`、`~*k`、`!runaway`、`!cs -l -o`、`!locks`、线程聚类 |
| **内存与句柄泄漏** | 堆持续增长、20 万对象常驻、句柄耗尽、Qt 缓存暴涨 | `!address -summary`、`!heap -s`、`!heap -stat`、`!heap -hl`、`s -q`、`!heap -l`、`!handle 0 f` |

几条在实战中真正有用的约定：

- **强制源码核对**：栈上的行号只是线索，不是结论；在给根因之前必须打开本地源码、读该行上下的上下文。
- **Minidump 分支**：dump 里没有堆结构时，自动改走 `!address -summary` + 全线程栈聚类，并给出可直接执行的 Full Dump 抓取参数（`.dump /ma`、`procdump -ma`、WER `LocalDumps`）。
- **输出天然有界**：凡是可能刷出上千行的命令，一律先落盘、再过滤、最后删除临时文件；`scripts/cdb-chain.ps1` 用 `-MaxLines` 与自动清理把这条规则变成机械保证。
- **证据阶梯与结论档位**：`!analyze -v` 的桶名、`MODULE_NAME` 只用来缩短候选集；结论必须指出被违反的不变量、证据，以及档位（仅诊断 / 候选修复 / 已确认修复）。

## 安装

仓库根目录**就是**技能包，最省事的装法是直接克隆到 skills 根目录：

```powershell
git clone <this-repo-url> "$env:USERPROFILE\.dsh\skills\windows-dump-analysis"
```

也可以把 `SKILL.md` 与 `scripts\` 复制到
`%USERPROFILE%\.dsh\skills\windows-dump-analysis\`，或把仓库根目录加进
`@deepseek-ai/dsh-skill-filesystem` 的 `customSkillDirs`。技能会立即出现在 catalog 中，无需重启。

前置条件：

- Windows 10/11，且安装了 Windows SDK 的 **Debugging Tools for Windows**
  （`C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe`）。只有 `dbghelp.dll` 这类文件的
  `Debuggers\x64` 目录是 redist，不是调试器。
- PowerShell 5.1 或更新版本（供辅助脚本使用）。
- 自己模块的匹配 PDB。Qt 官方安装包不带私有符号；要看到 Qt 的行号级栈，需要本地构建的 Qt。

## 使用辅助脚本

```powershell
$sc = "$env:USERPROFILE\.dsh\skills\windows-dump-analysis\scripts\cdb-chain.ps1"
$sym = 'C:\build\bin;SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols'

powershell -NoProfile -File $sc -List
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain crash
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain cluster
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain heapstat -Heap 00000228cfc70000
powershell -NoProfile -File $sc -Dump C:\dumps\app.dmp -Sym $sym -Chain instances -Symbol MyApp!Session -Range "00000228cfc70000 L?0x02100000"
```

可用链：`info` `crash` `frames` `threads` `cluster` `heap` `heapstat` `leak` `handles` `sources` `instances` `custom`。

## 真实 dump 上的验证

`tests/dumptest.cpp` 会构建一个带崩溃 / 死锁 / 泄漏三种模式的测试程序，`tests/run-tests.ps1`
重新生成真实 dump 并把所有链跑一遍当回归测试。以下数据实测自 Windows 10 19045、cdb
**10.0.28000.2957**、MSVC 18、Qt 6.8.4：

| 测量项 | 结果 |
|---|---|
| 20 万对象泄漏的 full dump | 37 MB；`!heap -l` 报 `200027 potential unreachable blocks`，耗时 258–346 秒 |
| 33 MB 堆范围上的 `s -q` vftable 扫描 | 20 万个实例，约 4 秒 |
| `.dump /ma` 上的 `!handle 0 f` | 可用（306 个 `File`、40 个 `Thread`，与测试程序一致） |
| `QObject` 布局 | `sizeof(QObject)==16`，`d_ptr` 在 +8，`QObjectData` 的 `q_ptr`/`parent`/`children` 在 +8/+0x10/+0x18 |

与旧文档不同的行为（本技能已按实测结果编码）：

| 主题 | cdb 10.0.28000 的实际情况 |
|---|---|
| `!heap -flt s <size>` | 已被移除，只打印 `HEAPEXT: !heap invalid option flag` |
| 帧号 | 只有 `kn` 会打印；`kP` 不打印，`knP` 是语法错误 |
| `!heap -l` 措辞 | `N potential unreachable blocks were detected.`（没有 `busy extra`，也不是 "leaks detected"） |
| `!heap -s` 列 | `Reserv/Commit/Virt/Free/...`，**没有** `Busy` 列 |
| `~*k` 线程头 | 当前线程标记为 `#  3  Id: ...` |
| `!cs -l -o` | 在 dump 上可用，并直接给出 `OwningThread DbgId = ~2s` |

## 回归靶场

[`windows-dump-lab`](https://github.com/yanxijian/windows-dump-lab) 是配套的故障注入仓库：一个 C++17 + Qt 靶场，含 30 个可选故障（空/野指针、UAF、堆栈越界、Qt 生命周期缺陷、死锁、卡死，以及堆/GDI/句柄/线程泄漏）。它会产出带匹配 PDB 的真实 dump，并附带 `expected_answers.json`，因此本技能的链可以做端到端回归。克隆为同级目录（`../windows-dump-lab`）后，该仓库的 `scripts/verify_with_skill.ps1` 会自动定位本仓库。

## 目录结构

```
SKILL.md                  技能正文（由 DeepSeek Harness 加载）
scripts/cdb-chain.ps1     有界 CDB 链式执行器（12 条链）
tests/dumptest.cpp        测试夹具：崩溃 / 死锁 / 泄漏三种模式
tests/run-tests.ps1       构建夹具、抓 dump、跑全部链
```

## 边界

按设计不覆盖：.NET/CLR 托管转储、内核 bugcheck、WinUI/XAML 分析。
Page heap（`!heap -p -a`）、`!heap -triage`、32 位与 ARM64 dump、TTD 录制均未被测试夹具覆盖；
技能里写明了各自的使用前提和必须产出的证据。

## 许可证

[MIT](LICENSE)
