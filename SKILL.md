---
name: windows-dump-analysis
description: "分析 Windows 用户态 .dmp 崩溃转储（纯 CDB 命令行、零 MCP）：面向 C++ 与 Qt 程序，覆盖崩溃（空指针/野指针、堆损坏 0xc0000374、跨线程操作 UI、QObject 悬空与 deleteLater 时序）、卡死与死锁（!cs/!locks、!runaway 死循环、主线程阻塞在事件循环外或 SendMessage）、内存与句柄泄漏（!address -summary、!heap -s/-stat/-hl、按 vftable 用 s -q 数实例、QObject/QPixmap 缓存、!handle）。用户给出 dump 文件，或要求排查崩溃、卡死、死锁、内存泄漏、句柄泄漏、Qt 程序假死时使用。"
---

# Windows Dump 分析（C/C++ · Qt）

用 `cdb.exe` 批处理模式分析用户态转储：`cdb -z <dmp> -c "..." ;q`，不依赖 MCP 服务、WinDbg GUI 或交互会话。适用范围限定在**原生 C/C++ 与 Qt**：崩溃、卡死/死锁、内存与句柄泄漏。输出形状与命令可用性按 **cdb 10.0.28000** 实测校准；换用更老/更新调试器时先按 §1.1 确认。

## 文档结构与加载规则

本技能是「入口 + 分层手册」：本文件只放每次都要用的内容（边界、环境、铁律、命令链骨架、路由）。场景细节在 `references/` 下，**按需加载**：

| 何时加载 | 文件 | 内容 |
|---|---|---|
| 崩溃（有异常码/异常上下文） | [`references/crash.md`](references/crash.md) | §5 起：异常判定、业务帧、指针与生命周期、Qt 专项、堆损坏 |
| 卡死/死锁（无异常、无进展） | [`references/hang-deadlock.md`](references/hang-deadlock.md) | §6：线程分类、主线程状态、锁与等待图、Qt 事件循环 |
| 内存/句柄泄漏 | [`references/leak.md`](references/leak.md) | §7：minidump 分支、堆统计与抽样、Qt 泄漏、句柄边界 |
| 下结论 / 出报告前 | [`references/method.md`](references/method.md) | §8：证据阶梯、五阶段、**结论档位**、验证闸门；§10：反模式 |
| 写报告 | [`references/report.md`](references/report.md) | §9：6 节模板 + 机器可读摘要 |
| 查命令 | [`references/cheatsheet.md`](references/cheatsheet.md) | §11：命令 → 输出处理速查 |

加载纪律：

1. 每个场景手册自带「完成判据」（`crash.md` §5.6、`hang-deadlock.md` §6.6、`leak.md` §7.8）——达到判据就收手。
2. **结论档位与修复依据以 `method.md` §8.3 为准**；报告字段与之一致。
3. 跨文件引用写成「文件名 §编号」（如 `crash.md crash.md §5.4`）；`SKILL.md §2.1` 指本文件的输出铁律。

## 0. 边界（先确认，再动手）

**本技能不覆盖**：.NET/CLR/SOS 托管异常（`0xE0434352`、`System.*` 栈、`!dumpheap`、`!clrstack`）、托管堆增长、WinUI/XAML 应用错误、内核 bugcheck（`0x000000XX`、`!analyze -v` 的 kernel 分支、`!pool`/`!process 0 0` 的主机级调试）。

- 若栈上出现 `clr.dll`、`coreclr.dll`、`mscorlib`、`System.Private.CoreLib`、`!CLRStack` 提示，或异常码是 `0xE0434352`：**停下**，说明这不在本技能范围内，不要用 `!heap`/`!cs` 硬解释托管对象。
- 若 dump 是 kernel dump（`BugCheck` 行、`!analyze -v` 报 `KERNEL_MODE_EXCEPTION`）：同样停下并说明。
- 托管/原生混合进程（C++/CLI）里定位到原生帧后，仍可用本技能；进入托管帧即止步。

## 1. 环境与前置检查

### 1.1 定位 cdb.exe

```powershell
$candidates = @(
  'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe',
  'C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe'
)
$cdb = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $cdb) { $cdb = (Get-Command cdb.exe -ErrorAction SilentlyContinue).Source }
$cdb
```

注意两类常见「看起来装了、其实没装」：

- `Debuggers\x64` 里**只有** `dbghelp.dll`、`dbgcore.dll`、`symsrv.dll`、`srcsrv.dll`：那是 SDK 的 redist 组件，不含调试器。需要安装 Windows SDK 的 **Debugging Tools for Windows** 特性。
- 商店版 WinDbg **也能批处理**：它提供 `cdbX64.exe` / `cdbX86.exe`（别名在 `%LOCALAPPDATA%\Microsoft\WindowsApps`，包内在 `...\WindowsApps\Microsoft.WinDbg_*\amd64\cdb.exe`）。本机实测 `cdbX64.exe -z <dump> -logo ... -c "..."` 可正常出结果；`scripts\cdb-chain.ps1` 会自动探测这些路径，`-Cdb` 可显式覆盖。

### 1.2 架构匹配（最容易白跑一遍的坑）

- **64 位调试器可以直接打开 32 位（WOW64）dump**：本机用 `cdbX64.exe` 分析 32 位 WPS 转储正常（`.effmach` 显示 x86），栈与异常上下文都能读。
- 需要 32 位扩展/上下文细节时，改用 `Debuggers\x86\cdb.exe`（脚本用 `-Arch x86`）。
- 只有 cdb 报 `This dump file is for a different architecture` 或打开后全是 `???` 时才换目录；这不常见。

### 1.3 符号路径（本地优先、公共符号兜底）

```text
-y "C:\work\build\bin;C:\work\pdb;SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols"
```

顺序 = 自己模块的 PDB 目录在前，微软公共符号服务器在后（`C:\Symbols` 是本地缓存，务必给）。

**公共符号不是可选项**：`!address`/`!heap` 需要 ntdll 的**完整类型符号**（扩展内部引用 `${$ntdllsym}!_PEB`）。只给本地 PDB 目录时，`!address -summary` 会打出一整屏 `Either you specified an unqualified symbol, or your debugger doesn't have full symbol information` 然后放弃，看起来像「dump 没有地址空间」。实测 `!heap -s`/`!heap -stat` 在这种路径下仍能出结果，但 `!address` 不行——遇到这屏横幅就去补 `SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols`，别怀疑 dump。

- **Qt 没有官方 PDB**：qt.io 安装包不带私有符号，`Qt6Core.dll` 只能拿到导出符号（`publics`），栈里显示 `Qt6Core!QObject::qt_static_metacall+0x1a` 但没有行号与局部变量。这属于能力边界，不要伪称能还原 Qt 内部结构。
- 若 Qt 是本地源码构建（如工作区的 `Qt6.8.4` 前缀 + `qt-everywhere-src-6.8.4` 源码），把构建输出的 PDB 目录加进 `-y`，并用 `-srcpath "D:\Codes\qt-everywhere-src-6.8.4" -lines` 换到源码行。
- 符号可疑时先 `!sym noisy` 再 `.reload /f <模块>`，只重载单个模块，别整体重来。

### 1.4 先看清是哪种 dump

首选 `.dumpdebug`（输出很长，必须重定向）确认是 minidump 还是 full、带了哪些数据流；下表用于交叉验证。

| 现象 | 含义 | 影响 |
|---|---|---|
| `.exr -1`、`.ecxr` 有输出 | 崩溃 dump，捕获了异常上下文 | 场景 A 可用 |
| `.exr -1` 报 `No export exception`/空 | 不是崩溃现场（挂起、手动 dump、WER 亲缘 dump） | 只能走场景 B/C，**不要**假装 `.ecxr` 有效 |
| `!address -summary` 大量 `?` | minidump，无完整内存 | `!heap`、`!address`、`!handle` 结论不可用 |
| `!heap` 报 `Heap 不可用` | 同上，或堆未初始化 | 只做栈分析 |

**dmp 类型直接决定能回答什么问题**，先确认再选场景。

### 1.5 从 CI 取 dump 与 PDB（可选）

dump 与 PDB 必须来自**同一次构建**，否则栈不可信。典型产物命名是 `Crash-Dumps-<test>-<arch>-<config>` 与 `Build-<arch>-<config>`（后者内含 PDB 的 zip）：

```powershell
gh run download <run_id> -R <owner>/<repo> -n "Crash-Dumps-<test>-x64-Debug" -D crash-dumps
gh run download <run_id> -R <owner>/<repo> -n "Build-x64-Debug" -D build
Expand-Archive build\build-Debug.zip -DestinationPath build\Debug   # 解出 PDB
```

把解压后的 PDB 目录放在 `-y` 最前面。时间戳不符时 cdb 会提示符号不匹配，此时只能按偏移分析，并在报告里写明。

## 2. 铁律：防爆上下文

任何一次工具调用里刷出上千行，都会挤掉后续分析所需的推理空间。以下规则是硬约束。

### 2.1 必须重定向的命令（禁止裸输出）

| 命令 | 为什么 |
|---|---|
| `~*k` / `~*kb` / `~*kP` | 每线程一栈，几十线程即上千行 |
| `!heap -stat`（无 `-grp`/`-h` 限制） | 全堆全尺寸桶 |
| `!heap -hl` / `!heap -l` / `!heap -a` | 全量条目/泄漏扫描，几万到几十万行 |
| `!handle 0 f` | 每进程数百到数千句柄 |
| `!address`（全量）、`!address -f:Heap` | 每区段一行 |
| `!cs`（全量）、`!locks` | 每临界区一段 |
| `!analyze -v` | 通常 80–300 行 |
| `.dumpdebug` | dump 头 + 全部数据流，几十行起 |
| `!runaway`（未裁剪时也可控，但一律重定向更省事） | 每线程一行 |

可以**直接**回显的（单次 ≤ 40 行）：`.lastevent`、`.exr -1`、`.effmach`、`|`、`.`、`lm`（模块多时也会超标，先 `lm` 后看行数）、单线程 `kn 20` / `kP 20`、`.frame`、`dv`、`dt`、`dc <addr> L40`、`!teb` 摘要。

### 2.2 输出预算与临时文件生命周期

1. 单次命令输出 **> 100 行**：先 `-logo <file.txt>` 落盘，**再**用 PowerShell 过滤，只把过滤结果读回来。
2. 每轮分析只用 **一个** 临时文件，放在当前工作目录，命名 `cdb-<场景>-<HHmmss>.txt`。
3. 过滤只取需要的部分：关键帧 `-First 10`；统计取**前 15 项**。
4. 本轮结论写进回答后**立即删除**临时文件；`.txt` 不留在仓库里，也不作为交付物。用户明确要求保留时，说明原因后放在 `_scratch/<任务>/` 下。
5. 一轮内不要重复抓同一份 dump：先想清楚要哪几个量，把命令合成一条 `-c`（`;` 分隔）。
6. 用 §3.6 的 `scripts/cdb-chain.ps1` 时，这条铁律由脚本强制执行（`-MaxLines` 截断 + 结束删除日志），但**过滤的判读责任仍在你自己**。

### 2.3 四个复用片段（跑 / 滤 / 取 / 删）

```powershell
# 1) 跑：一次打开 dump，日志落盘，结束即退出
function Invoke-Cdb {
  param([string]$Dump, [string]$Commands, [string]$Sym, [string]$Tag = 'run', [string]$SrcPath)
  $cdb = 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe'
  $log = Join-Path (Get-Location) ("cdb-$Tag-" + (Get-Date -Format 'HHmmss') + ".txt")
  $argv = @('-z', $Dump, '-y', $Sym, '-lines')
  if ($SrcPath) { $argv += @('-srcpath', $SrcPath) }
  $argv += @('-logo', $log, '-c', ($Commands.TrimEnd(';') + ';q'))
  & $cdb @argv | Out-Null
  $log
}

# 2) 滤：只取命中行（含后 3 行上下文），默认回显 10 行
function Show-Hits {
  param([string]$Log, [string]$Pattern, [int]$First = 10, [int]$After = 3)
  Select-String -Path $Log -Pattern $Pattern -Context 0, $After | Select-Object -First $First
}

# 3) 取：去掉系统、Qt 核心框架与 CRT 启动帧，剩下的第一个栈帧就是业务帧
$sysOrQt = '(nt|ntdll|KERNELBASE|KERNEL32|USER32|GDI32|win32u|ucrtbase|msvcrt|vcruntime140|msvcp140|combase|ole32|RPCRT4|Qt6Core|Qt6Gui|Qt6Widgets|Qt6Network|Qt6Qml)!'
# 帧行两列：x64 是 "SP`Ret"；x86（WOW64）是 "ChildEBP RetAddr"（8 位十六进制、无 backtick）
$frameRx = @(
  '^\s*(?:[0-9a-f]{2}\s+)?[0-9a-f]{8,}`[0-9a-f]{8,}\s+(?:[0-9a-f]{8,}`[0-9a-f]{8,}|-+`-+)\s+(.+)$',
  '^\s*[0-9a-f]{8}\s+[0-9a-f]{8}\s+(.+)$'
)
$frames = Get-Content $Log | ForEach-Object {
  $site = $null
  foreach ($rx in $frameRx) { if ($_ -match $rx) { $site = $matches[1].Trim(); break } }
  if (-not $site) { return }
  if ($site -notmatch '!' -and $site -notmatch '^<Unloaded_') { return }   # 也保留已卸载模块帧（崩溃点）
  if ($site -match $sysOrQt) { return }
  if ($site -match '!(__scrt_|invoke_main|mainCRTStartup|WinMainCRTStartup|_start)') { return }
  $site
}
$frames | Select-Object -First 10

# 4) 删
Remove-Item $Log -Force
```

## 3. 统一批处理骨架

### 3.1 标准调用

```powershell
$cdb = 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe'
$dmp = 'C:\dumps\App.exe.4321.dmp'
$sym = 'C:\work\build\bin;SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols'
$log = Join-Path (Get-Location) 'cdb-A-101500.txt'

& $cdb -z $dmp -y $sym -lines -logo $log -c ".reload;.lastevent;.effmach;.exr -1;.ecxr;kn 20;q"
```

要点：

- `-c` 里的命令用 `;` 分隔，**最后必须是 `q`**，否则进程会停在调试器提示符上不退出（在自动化里表现为挂死）。
- 命令里含 `$`（伪寄存器/变量）时，`-c` 用**单引号**包，避免 PowerShell 提前展开。
- 命令太长或引号太绕：写 `.txt` 命令文件，用 `-cf "<file>"`；文件里同样以 `q` 结尾。这比在 `-c` 里堆转义可靠。
- `-logo` 覆盖写、`-loga` 追加；不要在同名文件上并发跑两次 cdb。
- `-y` 已写全（含 `srv*缓存*服务器`）时不需要 `.symfix`。若确实要用，`.symfix C:\Symbols` 会**覆盖** `-y` 里的私有 PDB 目录，保留它们应改用 `.symfix+ C:\Symbols`。

### 3.2 每份 dump 的首轮归一化（必做）

```text
.lastevent        # 这份 dump 是为什么抓的（异常/挂起/手动）
.effmach          # 实际架构 x86/x64
|                 # 当前进程：PID、映像、线程数
.                 # 当前线程索引/TID
lm                # 模块基址与时间戳（判断 PDB 是否匹配）
.exr -1           # 异常记录（非崩溃 dump 会为空）
```

PDB 与映像不匹配（时间戳/校验和不符）时，栈上的符号名不可信，只能说「偏移处代码」；这是必须写进报告的限制，不能用猜测填补。

### 3.3 命令链叠加：一个 round 一条链

每启动一次 cdb 都要付一次符号加载的代价，所以把「要读的量」串成一条链，而不是反复开关进程。规则：

- 固定形态：**定位 → 选帧 → 取值 → 退出**，末尾必须 `q`。
- 每轮 ≤ 6 条命令，且**只允许一条重输出命令**；两条大输出命令串在一轮里会同时刷爆日志与上下文。
- 用 `.echo ==== ROUND2 ====` 在日志里打分隔，便于 `Select-String` 精确截取某一轮。
- 需要上一轮得到的地址（`Parameter[1]`、`OwningThread`、块地址）时，下一轮用**字面量**填进去；不要指望在一次 `-c` 里做参数传递——`-c` 不是脚本语言。确实要循环就用 `-cf` 命令文件 + `.foreach`，但优先保持无状态。

常用链（可直接放进 `-c`）：

| 目的 | 命令链 |
|---|---|
| 故障帧局部变量 | `.ecxr;.frame 3;dv /t /v;q` |
| 故障帧寄存器 | `.ecxr;.frame /r 3;q` |
| 带帧号的栈（`.frame` 的编号来源） | `.ecxr;kn 20;q` |
| 带参数的栈（无帧号） | `.ecxr;kP 20;q` |
| 从地址还原 C++ 类型 | `.ecxr;dq <obj> L2;ln poi(<obj>);q` |
| 堆块内容 + 归属 | `!heap -x <addr>;dc <addr> L40;q` |
| 锁持有者 → 该线程栈 | `!cs -l -o;~~[<TID>]s;kn 20;q`（`!cs` 会直接给 `OwningThread DbgId = ~2s`） |
| 按类型数实例 | `x <模块>!<类型>*;q` → 再 `s -q <范围> <vftable>;q` |
| dump 能力自检 | `.dumpdebug;!address -summary;!heap -s;q` |

顺序纪律：**先确认自己在哪一帧，再读这一帧的量**。`.frame` 之前跑 `dv` 读到的是错帧的局部变量——「变量值完全对不上」绝大多数是这么来的。

### 3.4 源码核对：拿到行号必须回读本地文件

`-lines` 会在栈帧后补源码位置（形如 `[d:\src\foo.cpp @ 187]`）。**行号是线索，不是结论**：构建机路径可能失效、源码可能已改、内联与优化会让行号落到调用点而非真实指令处。因此强制三步：

1. 抽取路径与行号（只取前 5 条唯一结果）。**先看 `!analyze -v` 的 `FAULTING_SOURCE_FILE` + `FAULTING_SOURCE_LINE_NUMBER`**——它往往直接给出「崩溃文件 + 行号」，比从栈文本里刮更快：

```powershell
Select-String -Path $log -Pattern '([A-Za-z]:\\[^:\r\n@]+\.(cpp|cxx|cc|h|hpp|hxx))(?: @ |:)(\d+)' -AllMatches |
  ForEach-Object { $_.Matches } |
  ForEach-Object { $_.Groups[1].Value + ':' + $_.Groups[3].Value } |
  Select-Object -Unique -First 5
```

（`-lines` 下栈帧形如 `[d:\src\foo.cpp @ 187]`，命令文件/`dv` 输出里也可能是 `foo.cpp:187`，两种都能命中。）

2. 用文件读取工具打开该文件，`offset = 行号-15`、`limit = 40`，读**上下文**而不是只看那一行。
3. 核对三件事并记进报告：该行是否确为故障指令/被调函数；对象与参数从哪来（上几行）；你推断的不变量是否与源码一致。

路径对不上时按顺序处理：

- PDB 记的是构建机绝对路径 → 用 `-srcpath` 追加本地源码根（调试器按路径尾部匹配），如 `-srcpath "D:\Codes\qt-everywhere-src-6.8.4;D:\work\MyApp"`。
- 有源服务器时在符号路径里加 `srv*` 条目，让调试器自行拉取。
- 都不行就**明确写「源码未核对」**，并按 method.md §8.3 把结论降到「仅诊断」或「候选修复」档位；不得用符号名想象代码。

Release + `/O2` 下行号会偏移，此时以反汇编为准（`uf <函数>`、`u <地址> L20`），并注明「行号为优化后近似」。首次在本会话读到的源码，才允许把 `fix_code_path_coverage` 记为 `read-this-session`。

### 3.5 全线程栈聚类：一次看清「谁在重复什么」

`~*k 20` 重定向后，按「前 3 个业务帧」聚类，直接回答「是不是大量线程在做同一件事」：

```powershell
$topFrames = 3      # 每类取前 N 个业务帧当指纹
$maxGroups = 10     # 最多输出多少类
$sysOrQt = '(nt|ntdll|KERNELBASE|KERNEL32|USER32|GDI32|win32u|ucrtbase|msvcrt|vcruntime140|msvcp140|combase|ole32|RPCRT4|Qt6Core|Qt6Gui|Qt6Widgets|Qt6Network|Qt6Qml)!'
$blocks = @(); $cur = $null
foreach ($line in Get-Content $log) {
  # 当前线程的头部是 "#  3  Id: ..."，其余是 "   0  Id: ..."
  if ($line -match '^\s*#?\s*\d+\s+Id:\s+[0-9a-f]+\.([0-9a-f]+)') {
    $cur = [pscustomobject]@{ Tid = $matches[1]; Biz = New-Object System.Collections.ArrayList; All = New-Object System.Collections.ArrayList }
    $blocks += $cur
  }
  else {
    # 帧行两列：x64 用 "SP`Ret"，x86 用 "ChildEBP RetAddr"；帧号只有 kn 才有
    $site = $null
    foreach ($rx in @(
        '^\s*(?:[0-9a-f]{2}\s+)?[0-9a-f]{8,}`[0-9a-f]{8,}\s+(?:[0-9a-f]{8,}`[0-9a-f]{8,}|-+`-+)\s+(.+)$',
        '^\s*[0-9a-f]{8}\s+[0-9a-f]{8}\s+(.+)$')) {
      if ($line -match $rx) { $site = $matches[1].Trim(); break }
    }
    if (-not $site) { continue }
    if ($site -notmatch '!' -and $site -notmatch '^<Unloaded_') { continue }
    [void]$cur.All.Add($site)
    if ($site -notmatch $sysOrQt -and $site -notmatch '^<Unloaded_') { [void]$cur.Biz.Add($site) }
  }
}
$blocks | Where-Object { $_.All.Count -gt 0 } | ForEach-Object {
  # 必须用 @() 包住 if：单帧线程否则会被拆成标量，$src[0] 取到字符串首字符
  $src = @(if ($_.Biz.Count -gt 0) { $_.Biz } else { $_.All })
  $n = [Math]::Min($topFrames - 1, $src.Count - 1)
  [pscustomobject]@{ Tid = $_.Tid; Key = ($src[0..$n] -join ' <- ') }
} | Group-Object Key | Sort-Object Count -Descending |
  Select-Object -First $maxGroups @{ n = 'Threads'; e = { $_.Count } }, Name
```

判读：

- 一类线程数 ≈ 总线程数 → 全局锁/事件/停止信号；关闭中或真死锁，看持有者。
- 大量线程停在同一业务函数且各有独立栈 → 每请求一线程/线程池堆积，是**线程泄漏**（每线程默认 1 MB 栈保留，`!address -summary` 的 `Stack` 会涨）。
- 各类停在不同业务函数但都等同一个句柄/CS → 锁争用，不是环。
- 少数线程无等待帧且 `!runaway` 时间高 → 死循环/活锁。

### 3.6 可选加速器：`scripts/cdb-chain.ps1`

本技能目录下带一个执行器，把「一次调用 = 一条链 + 有界回显 + 自动清理临时文件」变成机械保证。它是 §3.3 的封装，不是替代品；判断仍按 method.md §8 自己完成。

注意它**不参与技能发现**（DSH 只发现 `SKILL.md`），要用 `skill` 工具回报的 base directory 拼绝对路径：

```powershell
$base = '<skill 工具给出的 Base directory>'          # 例如 C:\Users\<you>\.dsh\skills\windows-dump-analysis
$sc   = Join-Path $base 'scripts\cdb-chain.ps1'   # 32 位 dump 加 -Arch x86（x64 也能直接打开）
$sym  = 'C:\pdb;SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols'

powershell -NoProfile -File $sc -List
powershell -NoProfile -File $sc -Dump C:\dumps\a.dmp -Sym $sym -Chain info
powershell -NoProfile -File $sc -Dump C:\dumps\a.dmp -Sym $sym -Chain crash -Src D:\Codes\MyApp
powershell -NoProfile -File $sc -Dump C:\dumps\a.dmp -Sym $sym -Chain cluster
powershell -NoProfile -File $sc -Dump C:\dumps\a.dmp -Sym $sym -Chain heapstat -Heap 00000228cfc70000
powershell -NoProfile -File $sc -Dump C:\dumps\a.dmp -Sym $sym -Chain handles
powershell -NoProfile -File $sc -Dump C:\dumps\a.dmp -Sym $sym -Chain instances -Symbol MyApp!Session -Range "00000228cfc70000 L?0x02100000"
powershell -NoProfile -File $sc -Dump C:\dumps\a.dmp -Sym $sym -Chain custom -Commands '.ecxr;.frame 3;dv /t /v'
```

| `-Chain` | 等价链 | 回显形态 |
|---|---|---|
| `info` | `.dumpdebug;!address -summary;!heap -s` | 只留 Mini Dump/Stream/Region/堆表行 |
| `crash` | `.lastevent;.exr -1;.ecxr;kn 20` | 异常记录 + 寄存器 + 带帧号的栈 |
| `frames` | `.exr -1;.ecxr;kP 30` | 剔除系统/Qt/CRT 启动后的前 12 个业务帧 |
| `threads` | `~*k 20` | 每线程一行：TID + 首个等待帧 |
| `cluster` | `~*k 40` | 按 top3 业务帧聚合，最多 12 类 |
| `heapstat` | `!heap -stat -h <heap> -grp S 15` | 堆头 + 桶表（LFH 堆会有两张表） |
| `leak` | `!heap -l` | 摘要行 + 可疑块行数（实测 4–6 分钟） |
| `handles` | `!handle 0 f` | 按 Type 聚合前 15 |
| `sources` | `.exr -1;.ecxr;kP 40` | 去重后的 `path:line` 前 8 条 |
| `instances` | `x <Symbol>*` → `s -q <Range> <vftable>` | vftable 地址 + 实例数 + 前 3 个对象地址 |
| `custom` | 你的 `-Commands` | 前 90 行 |

行为约定：日志写当前目录 `cdb-<chain>-<HHmmss>.txt`，结束即删（加 `-KeepLog` 保留并打印路径）；回显上限 `-MaxLines`（默认 90）；自动剔除 cdb 登录期噪声（扩展库、NatVis、符号路径回显）；出错只打一行 `ERROR: ...` 并以 1 退出；`-Cdb` 可显式指定调试器路径。所有链已在真实 dump（full / 附加抓取 / 20 万对象泄漏）上跑通。

**回归靶场**：配套仓库 `windows-dump-lab` 提供 30 个可选故障场景（空/野指针、UAF、堆栈越界、Qt 生命周期、死锁、卡死、堆/GDI/句柄/线程泄漏），每个场景都能产出带匹配 PDB 的真实 dump，并附 `expected_answers.json`。把它克隆成本仓库的同级目录（`../windows-dump-lab`），即可用 `scripts\verify_with_skill.ps1` 调用本技能的链做端到端回归；本技能不依赖靶场即可单独工作。

## 4. 场景路由

| 证据 | 场景 | 起点 |
|---|---|---|
| 有异常码/异常上下文，进程因异常退出 | A 崩溃 | crash.md §5 |
| 无异常码，进程不响应/CPU 打满/界面卡住 | B 卡死 | hang-deadlock.md §6 |
| 进程存活但内存/句柄持续上涨，或 OOM/`bad_alloc` | C 泄漏 | leak.md §7 |
| 崩溃发生在堆管理器内部（`0xC0000374`、`RtlpHeap*`、`RtlReportFatalFailure`） | A 的堆损坏分支 | crash.md §5.4 |
| 崩溃栈顶是 `QObject::~QObject`/`QMetaObject::activate`/`QWidget*` | A 的 Qt 分支 | crash.md §5.5 |
| 分配失败（`0xC0000017`、`0x8007000E`、`std::bad_alloc`） | 先 C 的 leak.md §7.2 证明是耗尽还是泄漏 | leak.md §7 |

一条纪律：**`!analyze -v` 的 `Probably caused by` 只是路由线索，不是根因**。它按桶统计猜模块，会说「Qt6Core.dll 导致崩溃」，而真正的空指针来自业务代码。永远回到帧、指针和源码。
