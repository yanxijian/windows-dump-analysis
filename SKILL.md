---
name: windows-dump-analysis
description: "分析 Windows 用户态 .dmp 崩溃转储（纯 CDB 命令行、零 MCP）：面向 C++ 与 Qt 程序，覆盖崩溃（空指针/野指针、堆损坏 0xc0000374、跨线程操作 UI、QObject 悬空与 deleteLater 时序）、卡死与死锁（!cs/!locks、!runaway 死循环、主线程阻塞在事件循环外或 SendMessage）、内存与句柄泄漏（!address -summary、!heap -s/-stat/-hl、按 vftable 用 s -q 数实例、QObject/QPixmap 缓存、!handle）。用户给出 dump 文件，或要求排查崩溃、卡死、死锁、内存泄漏、句柄泄漏、Qt 程序假死时使用。"
---

# Windows Dump 分析（C/C++ · Qt）

用 `cdb.exe` 批处理模式分析用户态转储：直接 `cdb -z <dmp> -c "..." ;q`，不依赖任何 MCP 服务、WinDbg GUI 或交互会话。所有步骤都能由一条命令链（§3.3）完成：不启动调试服务端、不起 MCP 桥、不开 GUI。
适用范围限定在**原生 C/C++ 与 Qt**：崩溃、卡死/死锁、内存与句柄泄漏。
文中的输出形状与命令可用性按 **cdb 10.0.28000** 实测校准（含 `!heap -flt` 已被移除、帧号只有 `kn` 才有这类差异）；换用更老或更新的调试器时，先按 §1.1 确认版本。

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
- Microsoft Store 版 WinDbg（`windbgx`）不提供可用于批处理的 `cdb.exe`。

### 1.2 架构匹配（最容易白跑一遍的坑）

- dump 与 cdb 必须同架构：32 位 dump 用 `Debuggers\x86\cdb.exe`，64 位用 `x64`。
- 不匹配时 cdb 会直接报 `This dump file is for a different architecture` 或打开后全是 `???`。遇到就换目录，不要试图用 `.effmach` 绕过。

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
$frameLine = '^\s*(?:[0-9a-f]{2}\s+)?[0-9a-f]{8,}[`][0-9a-f]{8,}\s+'   # 帧号只有 kn 才有，故前缀可选
$frames = Get-Content $Log | Where-Object {
  $_ -match $frameLine -and
  $_ -match '!' -and                                                 # 排掉反汇编行与 s -q 结果行
  $_ -notmatch $sysOrQt -and
  $_ -notmatch '!(__scrt_|invoke_main|mainCRTStartup|WinMainCRTStartup|_start)'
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
- 都不行就**明确写「源码未核对」**，并按 §8.3 把结论降到 `candidate-pending-verification`；不得用符号名想象代码。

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
  # 帧号只有 kn 才有；~*k 的行以 Child-SP 开头，所以前缀可选
  elseif ($cur -and $line -match '^\s*(?:[0-9a-f]{2}\s+)?[0-9a-f]{8,}[`][0-9a-f]{8,}\s+(?:[0-9a-f]{8,}[`][0-9a-f]{8,}|-+[`]-+)\s+(.+)$') {
    $site = $matches[1].Trim()
    if ($site -notmatch '!') { continue }        # 排掉反汇编行与 s -q 结果行
    [void]$cur.All.Add($site)
    if ($site -notmatch $sysOrQt) { [void]$cur.Biz.Add($site) }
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

本技能目录下带一个执行器，把「一次调用 = 一条链 + 有界回显 + 自动清理临时文件」变成机械保证。它是 §3.3 的封装，不是替代品；判断仍按 §8 自己完成。

注意它**不参与技能发现**（DSH 只发现 `SKILL.md`），要用 `skill` 工具回报的 base directory 拼绝对路径：

```powershell
$base = '<skill 工具给出的 Base directory>'          # 例如 C:\Users\<you>\.dsh\skills\windows-dump-analysis
$sc   = Join-Path $base 'scripts\cdb-chain.ps1'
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
| 有异常码/异常上下文，进程因异常退出 | A 崩溃 | §5 |
| 无异常码，进程不响应/CPU 打满/界面卡住 | B 卡死 | §6 |
| 进程存活但内存/句柄持续上涨，或 OOM/`bad_alloc` | C 泄漏 | §7 |
| 崩溃发生在堆管理器内部（`0xC0000374`、`RtlpHeap*`、`RtlReportFatalFailure`） | A 的堆损坏分支 | §5.4 |
| 崩溃栈顶是 `QObject::~QObject`/`QMetaObject::activate`/`QWidget*` | A 的 Qt 分支 | §5.5 |
| 分配失败（`0xC0000017`、`0x8007000E`、`std::bad_alloc`） | 先 C 的 §7.2 证明是耗尽还是泄漏 | §7 |

一条纪律：**`!analyze -v` 的 `Probably caused by` 只是路由线索，不是根因**。它按桶统计猜模块，会说「Qt6Core.dll 导致崩溃」，而真正的空指针来自业务代码。永远回到帧、指针和源码。

## 5. 场景 A：崩溃（Crash）

### 5.1 建立异常上下文

```text
.lastevent
.exr -1
.ecxr
r
kn 20            # 带帧号，.frame N 的 N 来自这里
kP 20            # 带参数，但没有帧号（n 与 P 不能叠加：knP 会报 Couldn't resolve error）
```

`.ecxr` 把上下文切到保存的异常帧；**不切就 `k` 得到的是「当前选中线程」的栈，可能不是崩溃线程**。识别信号：`kP` 的 Call Site 列出现 `0x50`、`0x2` 这类明显不是地址的值，说明你在走 dump 的默认上下文（抓取线程），不是故障帧。`.exr -1` 为空时明确写「本 dump 未捕获异常上下文」，然后按场景 B/C 处理。

`!analyze -v` 可以跑（实测 260 行），但按 §2.1 重定向，只取这几行：

```powershell
Show-Hits -Log $log -Pattern '^(EXCEPTION_CODE|EXCEPTION_PARAMETER|ExceptionAddress|READ_ADDRESS|WRITE_ADDRESS|FAULTING_IP|FAULTING_SOURCE_FILE|FAULTING_SOURCE_LINE_NUMBER|SYMBOL_NAME|MODULE_NAME|FAILURE_BUCKET_ID|STACK_TEXT)' -First 14
```

注意键名实况：异常码是 `EXCEPTION_CODE_STR: c0000005`（不是 `EXCEPTION_CODE`），地址是混合大小写的 `ExceptionAddress:`，另外 `FAILURE_BUCKET_ID`、`SYMBOL_NAME`、`FAULTING_SOURCE_FILE` + `FAULTING_SOURCE_LINE_NUMBER` 都直接可用——后者能省掉 §3.4 里从栈文本刮行号那一步。

### 5.2 异常码判定表

| 异常码 | 含义 | 下一步 |
|---|---|---|
| `0xC0000005` | 访问冲突。参数 0 = 读(0)/写(1)/执行(8)，参数 1 = 访问地址 | §5.3、§5.4 |
| `0xC0000374` | 堆损坏（堆管理器检测到） | §5.4 堆损坏分支 |
| `0xC0000409` | fail-fast。子码：`0` 老式 GS 溢出、`2` 栈 cookie 被改写、`3` 堆链表损坏、`7` = `FAST_FAIL_FATAL_APP_EXIT`（`abort`、未捕获 C++ 异常走到 `std::terminate`）、`8` 范围检查（`/RTC`） | 按子码分流：栈越界 / 堆损坏 / 异常未捕获 |
| `0xC00000FD` | 栈溢出 | `!teb` 看 StackLimit，`k 60` 找重复递归环 |
| `0xE06D7363` | MSVC C++ 异常未捕获（`throw` → `terminate`） | 取抛出的对象类型，见下 |
| `0x80000003` | 断点：`Q_ASSERT`、`__debugbreak`、`DebugBreak()`；**也可能是附加调试器抓 dump 留下的断点记录** | 先看栈上有没有 `DbgBreakPoint`+`DbgUiRemoteBreakin`：有则说明「这是抓取手段」，不是程序断言 |
| `0xC0000017` / `0x8007000E` | 内存/提交耗尽 | 转 §7，先证明耗尽而非泄漏 |

`0xE06D7363` 取 C++ 异常对象类型（纯原生，不需要任何托管扩展）：

```text
.exr -1                       # 记下 Parameter[1]（异常对象地址）与 Parameter[2]（ThrowInfo）
dps <Parameter[1]> L4         # 首 qword 是 vftable
ln <该 qword>                 # → msvcp140!std::runtime_error::`vftable' 之类，类名直接出来
```

### 5.3 定位首个非系统/非 Qt 核心框架的业务栈帧

用 §2.3 的第 3 个片段过滤掉 `ntdll`/`KERNELBASE`/`ucrtbase`/`vcruntime`/`msvcp140` 与 `Qt6Core|Qt6Gui|Qt6Widgets` 后，**第一个残留帧就是业务代码**，记录 `模块!符号+偏移` 与源码行（有 `-lines` 时）。

判定要点：

- 过滤结果为空：崩溃确实发生在库内部（如 `memcpy` 里）。这时保留完整 `kP 20`，从参数反推调用者——`kP` 的第 2、3 列就是每帧的 `Child-SP` 和返回地址，返回地址 `ln` 一下能定位调用点。
- 栈被截断：`.kframes 200` 再 `kn`；或确认是否 `0xC00000FD` 导致的栈耗尽。
- 不要因为「业务帧看起来在 `std::function::operator()`」就停在标准库：用 `dps` 取 `std::function` 内部的目标指针再 `ln`，才能落到真实 lambda 所在模块。

### 5.4 指针与生命周期判定

**空指针**：AV 地址很小（`0x0`、`0x8`、`0x18`…，通常 < 64 KB），且 `kP` 里对应帧的 `this` 参数为 0。

```text
.exr -1            # 取 Parameter[1] = 访问地址
dq poi(@rsp) L8    # 需要时手工读栈上参数（fcall/成员函数两种调用约定不同）
```

空 `this` 调用虚函数会读 `[0]` 取 vftable，表现为 AV 在 `0x0` 读——这类栈顶常常直接停在业务成员函数的第一条指令，很好认。

**野指针/UAF**：访问地址落在堆或栈范围内，但对象已失效。判定顺序：

```text
!heap -x <访问地址>         # 落在哪个块？是否 busy
!heap -p -a <访问地址>      # 有 page heap 时给出 alloc/free 栈（最强证据）
```

- `!heap -x` 找到块且 `busy`：对象仍在，问题更可能是**内容被覆盖**或逻辑错误，而不是 UAF。
- 找不到块但地址在堆段内：典型 UAF（块已归还、地址是残值）。
- 地址靠近当前线程栈：野指针指到了栈，查「返回局部变量地址」「跨线程持有栈上对象」。

**teardown 断言不是崩溃点**：程序退出路径上的断言（泄漏检测器、`Q_ASSERT`、"`_allocations.empty()`" 之类）是**检测者**。用一条链把检测器自己的记账读出来，再回灌到堆命令：

```text
.ecxr;.frame <断言所在帧>;dv /t /v;q          # 先看 this 与断言参数
dt <检测器类型> <this 地址>;q                  # 私有 PDB 可用时直接展开成员容器
dq <容器地址> L6;q                             # 无类型信息时按偏移读 std::vector/QList 的头
```

容器头里通常存着「未释放项的地址」或「分配时的返回地址」，两者都能接着用：地址回灌 `!heap -x <addr> -v`，返回地址回灌 `ln`。不要在这个断言上直接下「堆损坏」结论——它只证明**有东西没归还**。

**堆损坏（`0xC0000374`）**：这是最容易误判的一类，必须守住两条原则：

1. 堆管理器是**检测者（detector）**，不是**写入者（writer）**。崩溃点通常是后续的 alloc/free，真正的越界写发生在更早。
2. 没有 page heap / 分配历史时，dump 里**不存在**写入点证据。此时应明确写「检测点已定位、写入点未获取」，并提出 `gflags /p /enable App.exe /full` 复现（说明内存开销、时序变化，并给出关闭方式 `gflags /p /disable App.exe`）。

可用的取证命令：

```text
!heap -triage               # 唯一能验证 LFH 损坏的方式（!heap -v 不行）
!heap -p -a <损坏块地址>     # page heap：alloc/free 栈
!analyze -v                 # 重定向，取 FREE 栈/分配栈
```

### 5.5 Qt 专项

**先判定线程身份**。GUI 线程 = 跑 `QEventDispatcherWin32::processEvents` 的那个线程，通常 `~0`，但**不要假定**。在重定向的 `~*k 20` 里找：

```powershell
Show-Hits -Log $log -Pattern 'QEventDispatcherWin32!|QEventLoop!QEventLoop::exec|QCoreApplication!QCoreApplication::exec' -First 6
```

对应行首的线程号才是 GUI 线程；用它和崩溃线程比对。

**跨线程操作 UI**：崩溃栈含 `Qt6Gui` 里的 `QWidget`/`QWindow`/`QBackingStore` 符号，且当前线程 ≠ GUI 线程。往回找线程入口（`Qt6Core!QThreadPrivate::start`、`_beginthreadex`、`std::thread` 的 `_Thrd_start`），那个业务 lambda 就是违规点。典型症状：`QObject::killTimer` 的 assert、`QWidget::setVisible` 在非 GUI 线程崩溃、`QPainter` 报 `QPainter::begin: Paint device returned engine == 0`。

**`QObject` 悬空指针**：栈含 `QMetaObject::activate` / `QObject::qt_static_metacall` / `QMetaCallEvent::placeMetaCall` / `QObject::~QObject`，且操作的 `this` 指向已释放内存。

`QObject` 头部布局（Qt 6.8.4 / MSVC x64，源码 + 运行时双重验证：`sizeof(QObject)==16`，`d_ptr` 在 +8，`QObjectData` 的 `q_ptr`/`parent`/`children` 分别在 +8/+0x10/+0x18）：

```text
dq <QObject 地址> L2           # [0]=vfptr  [8]=d_ptr
dq poi(<QObject 地址>+8) L4    # [0]=QObjectData 的 vfptr  [8]=q_ptr  [0x10]=parent  [0x18]=children(QList)
```

用途：

- `dq <obj> L1` → `ln <首 qword>`：vftable 符号直接给出**最派生类名**。这是从裸地址还原 C++ 类型的通用手段，堆抽样里同样适用。
- `QObjectData::q_ptr` 不等于对象地址：对象已被覆盖，或这不是 `QObject`（错位）。
- `parent == 0`：无父对象——泄漏候选（§7.5），也可能是本该由 `deleteLater` 回收。

**`deleteLater` 时序问题**，三种可区分形态：

| 栈特征 | 成因 |
|---|---|
| `QCoreApplicationPrivate::sendPostedEvents` + `QObject::~QObject`，且随后仍访问该对象 | `deleteLater` 已执行，但另有裸指针/容器继续使用 |
| `QObject::~QObject` 被调用两次 | 手动 `delete` 与 `deleteLater` 混用 |
| 事件循环不在跑（`QThread` 无事件循环，栈上没有 `QEventLoop::exec`） | `deleteLater` 永不投递 → 对象常驻（泄漏而非崩溃） |

**`Q_ASSERT`/`qFatal`**：`0x80000003`（Debug）或 `0xC0000409`（Release 下 `qFatal` 走 `abort`/fastfail）。栈上会有 `Qt6Core!qt_message_fatal` / `QMessageLogger::fatal`，往上一帧就是触发断言的业务代码；`!analyze -v` 的 `FAIL_FAST_*` 子码可辅助区分。

### 5.6 场景 A 完成判据

- 异常码 + 异常上下文已确立，或明确说明缺失。
- 业务帧已定位到 `模块!符号+偏移`（有 PDB 时到源码行）。
- 指针状态有证据：空 / 已释放 / 被覆盖，三者不同结论。
- 崩溃线程与 GUI 线程的关系已说明（Qt 崩溃必须有这一条）。
- 修复针对被违反的不变量（生命周期、线程亲和性、边界），不是「加个判空糊过去」。

## 6. 场景 B：卡死与死锁（Hang / Deadlock）

### 6.1 先确认是挂起，不是无异常崩溃

```text
.lastevent
!analyze -v -hang     # -hang 走挂起分析分支；重定向，只取结论块
```

`.lastevent` 只是「dump 为什么被写下」，它**不能**证明「没有崩溃」或「一定死锁」。缺异常上下文 + 进程仍在 + 无进展，才构成挂起。

### 6.2 全线程分类（必须重定向）

```powershell
Invoke-Cdb -Dump $dmp -Sym $sym -Tag 'B' -Commands '~*k 20'
```

过滤出等待类栈顶，按线程归并：

```powershell
Show-Hits -Log $log -Pattern 'NtWaitForSingleObject|NtWaitForMultipleObjects|NtUserMessageCall|NtUserGetMessage|NtUserWaitMessage|NtAlpcSendWaitReceivePort|NtRemoveIoCompletion|NtWaitForWorkViaWorkerFactory|RtlEnterCriticalSection|RtlAcquireSRWLock|WaitForSingleObject' -First 10 -After 1
```

**高 CPU 死循环**（与阻塞相反的一类）：

```text
!runaway        # 各线程累计 CPU 时间，最大的那个是嫌疑
```

`!runaway` 时间最大的线程，其栈顶是业务函数**且没有任何等待帧** → 死循环/活锁（不是死锁）。前提是 dump 里带线程时间（`/ma` 或 `/mt`）；不带 `t` 的 minidump 上数值全为 0，此时只能靠两次栈采样对比，或改看 `!ttime`。可能需要在问题复现时抓两次 dump 对比 `!runaway` 增量；单次快照只能给嫌疑，不能定量。注意 `!runaway` 的数值是累计值，进程运行久时小线程也会有可观时间。

### 6.3 主线程（GUI 线程）判定：在事件循环里，还是外？

选中疑似主线程后：

```text
~0s
kn 20            # 带帧号；要看参数再补 kP 20
```

| 栈形态 | 结论 |
|---|---|
| `QEventLoop::exec` ← `QCoreApplication::exec` ← `QApplication::exec` ← `NtUserGetMessage`/`NtUserWaitMessage` | 事件循环空闲。UI 不响应是**别的原因**（窗口线程被别的锁挡住、绘制线程死锁、消息被过滤），不是「主线程死锁」 |
| 栈顶 `WaitForSingleObject`/`RtlEnterCriticalSection`/`SendMessage` 且下方**没有** `QEventLoop::exec` | 真正卡在事件循环**外**，这里就是卡死点 |
| 栈里出现**多个** `QEventLoop::exec` 帧 | 嵌套事件循环（`QDialog::exec`、`QMessageBox::exec`、`processEvents`），重入风险极高，是大量「偶发卡死」的根源 |
| `Qt6Core!QThread::wait` 出现在 GUI 线程 | GUI 线程在等工作者线程；若该线程又要同步回调 GUI，即死锁 |

不要把 `~0` 当铁律：线程号与 GUI 线程不一定一致，用 §6.2 的过滤结果确认。

### 6.4 锁与等待图

```text
!cs -l -o         # 首选：只列已锁定，并打印持有者栈
!locks            # 备选：按 CritSec 列出，附 OwningThread 与 *** Locked
```

`!cs -l -o` 对每个锁给出 `OwningThread`（TID）、`RecursionCount`、`LockCount`，以及**`OwningThread DbgId = ~2s`**——这一行直接就是线程选择器，接着 `~2s` 或 `~~[<TID>]s` 就能跳到持有者，再 `kn 20` 看它在等谁。

实测输出（10.0.28000、cdb 附加抓的 full dump，两个 CS 互锁）：

```text
Critical section   = 0x00007ff61c0d84f0 (dumptest!g_csB+0x0)
LOCKED
OwningThread       = 0x00000000000041b8
OwningThread DbgId = ~2s
OwningThread Stack = ... ntdll!RtlEnterCriticalSection ... dumptest!DeadlockThread+0x35
```

**限制要说清楚**：`!locks`/`!cs` 依赖 `_RTL_CRITICAL_SECTION_DEBUG` 链；在缺符号、被裁剪的 minidump、或较老的构建上可能为空或只列出少数锁——**空不等于没有锁竞争**。这时：

- 从 `RtlEnterCriticalSection`/`RtlAcquireSRWLockExclusive` 帧的**参数**取锁地址，再 `!cs <地址>` 或 `dq <地址> L4` 解读 `OwningThread`。
- **Qt 的 `QMutex`/`QReadWriteLock` 在 Windows 上基于 SRWLOCK**，本来就不出现在 `!locks` 里；`QWaitCondition` 基于 CONDITION_VARIABLE。Qt 死锁主要靠**栈 + 等待对象地址**，不要指望 `!locks`。
- 需要确定性的锁序证据时，抓 WCT（等待链遍历）或 ETW，而不是反复猜。

等待图（每个边一行，写进报告）：

```text
线程 0x1A2C -> 等待 CS 0x00A1B2C0 -> 持有者 TID 0x3D40
线程 0x3D40 -> 等待 Event 0x000000F4 -> 由 TID 0x1A2C 置位
=> 环：0x1A2C -> 0x3D40 -> 0x1A2C
```

只有**闭合成环**才叫死锁；只有单向长链时，正确的是「最深层阻塞点」，或「慢响应者」。

**`SendMessage` 死锁**：跨线程 `SendMessage` 会同步等目标线程处理消息。栈特征为 `USER32!SendMessage*` → `NtUserMessageCall` / `NtUserWaitMessage`。若目标线程又在等发送者（典型：GUI 线程 `SendMessage` 给工作线程创建的窗口，而工作线程正 `QThread::wait`/等 GUI 释放的锁），即环路。修复方向是改异步投递（`PostMessage`/`QMetaObject::invokeMethod` + `Qt::QueuedConnection`）、缩短锁范围、把阻塞调用移出临界区。

### 6.5 Qt 事件循环专项

- **`Qt::BlockingQueuedConnection`**：跨线程信号槽的同步等待，本质是「投递事件 + 等信号量」。栈上表现为 `QMetaObject::activate` → `QSemaphore::acquire`。GUI 线程等工作者、工作者又以 BlockingQueued 回 GUI，就是确定性死锁。
- **`QThread::wait()` 在 GUI 线程**：等待期间不处理事件，工作者若 `invokeMethod` 到 GUI 就永远等不到。
- **`QCoreApplication::processEvents` 重入**：在槽里调 `processEvents` 会重入事件分发，可能再次进入同一槽 → 递归/半状态崩溃，也可能表现为「卡在某个对话框里」。
- **模态对话框嵌套**：`QDialog::exec` 内部跑新事件循环，外层 `exec` 不返回；栈上多个 `QEventLoop::exec` 即为证据。
- **`QEventDispatcherWin32` 的唤醒事件**：工作线程若等在 `QWaitCondition` 上，而唤醒者已退出（无线程再 `wakeOne`），表现为「丢失唤醒」而非环——报告中要区分「环」与「无人唤醒」。

**C++20 协程与异步链上的持锁**（Qt 的 `QFuture`、自研 `co_await` 封装同理）：互斥量归属于**线程**，不归属于协程帧。若在 `std::mutex`/`QMutex`/`QReadWriteLock` 的临界区内出现挂起点（`co_await`、`co_yield`、`QEventLoop` 重入、同步 `wait`），恢复时可能已换线程 → 释放方与持有方不一致，表现为「偶发卡死」或锁状态怎么看都对不上。

在 dump 里怎么认：

- 栈上出现 `std::coroutine_handle<void>::resume`、`_Resume`、被 `co_await` 展开的函数名，且外层仍有锁帧；
- 不要指望从 SRWLock/mutex 里读出 owner：标准互斥量没有可靠的 owner 字段，`!cs` 也不覆盖 SRW；
- 结论只能到「临界区覆盖了挂起点」这一层，靠 §3.4 读源码坐实 acquire 与 release 之间的每个挂起点。

修复形态：锁内只取快照（带版本号），出锁后 await，恢复后重新校验版本与生命周期。换 `recursive_mutex` 或 `shared_mutex` 并不能解决挂起期间的归属问题。

**TTD 的边界**：`.run` 录制能回答「谁先改了这块内存」，但它不是 dump。本技能的批处理骨架按 dump 设计，遇到 `.run` 要先确认当前 cdb 版本是否支持 TTD 回放（`!tt.index`）；不支持就明确说明要另开录制环境（会改变时序、占大量磁盘），不要拿 dump 假装有时间线。

### 6.6 场景 B 完成判据

- 已说明「挂起」的依据（`.lastevent` + 无异常上下文 + 无进展）。
- 主线程状态已判定：事件循环内 / 外 / 嵌套。
- 若声称死锁：给出了闭合的等待边与每边的 TID、对象地址。
- 若声称死循环：给出 `!runaway` 数值与无等待帧的栈证据。
- 缺失的锁信息（`!locks` 为空、无 WCT）已写明，而不是当成「无锁问题」。

## 7. 场景 C：内存与句柄泄漏（Memory & Handle Leak）

### 7.0 先判这份 dump 带不带得动堆分析（Minidump 分支）

几十 MB 的转储通常是 minidump：只有模块、线程栈和少量内存，**堆管理器结构不在里面**。先花一条链判定，能省掉一整轮无效分析：

```text
.dumpdebug;!address -summary;!heap -s;q
```

`.dumpdebug` 的真实形状（10.0.28000，`/ma` 抓的 full dump）：

```text
----- User Mini Dump Analysis
MINIDUMP_HEADER:
NumberOfStreams 18
Flags           00661826
                00000002 MiniDumpWithFullMemory
                00000004 MiniDumpWithHandleData
Streams:
Stream 5: type Memory64ListStream (9), size 000012B0, RVA 00033954
Stream 10: type HandleDataStream (12), size 00003C60, RVA 00028F04
```

看两处就够：**有没有 `Memory64ListStream`**（有没有全内存），**有没有 `HandleDataStream`**（`!handle` 能不能用）。输出很长，必须重定向：

```powershell
Show-Hits -Log $log -Pattern 'Mini ?Dump|MINIDUMP_HEADER|NumberOfStreams|Streams:|Stream \d+: type' -First 20 -After 0
```

注意 `Mini Dump` 中间有空格，只写 `MiniDump` 会漏掉 `----- User Mini Dump Analysis`；另外 cdb 打开 dump 时的横幅 `User Mini Dump File with Full Memory : Only application data is available` 是第二条独立线索。

| 现象 | 结论 | 走法 |
|---|---|---|
| 无 `Memory64ListStream`，`!heap -s` 报读不到堆 | 典型 minidump | §7.0.1 |
| `!address -summary` 大量 `?`，合计远小于任务管理器里的进程占用 | 地址空间不完整 | 数值只能当下界，不能当总量 |
| 有 `Memory64ListStream` + `HandleDataStream`，`!heap -s` 有输出 | 带堆的 dump（`/ma`） | §7.1 起正常走 |

#### 7.0.1 Minidump 下仍值得做的两件事

1. **地址空间画像**：`!address -summary` 给出的是**已捕获**区段的分类，绝对值偏小，但**比例**通常仍可用——`Stack` 异常高 = 线程多/栈大；`Mapped` 高 = 文件映射未释放；`Image` 高 = 反复 `LoadLibrary`。
2. **全线程栈聚类**（§3.5）：minidump 的线程栈是完整的，这条路性价比最高。
   - 大量线程停在同一业务函数 → 每请求一线程/线程池堆积（线程泄漏，先吃 VA 再吃提交）；
   - 线程数暴涨而每个栈只有一行业务帧 → `QThread`/`std::thread` 创建后未 `quit`+`wait`+回收。

可选的兜底：在已捕获范围内按特征串搜（慢，必须限定范围并重定向）：

```text
s -su <起始地址> L?<长度> "窗口标题"     # 按 UTF-16 串找；范围用 !address -summary 里的区段
```

#### 7.0.2 堆信息缺失时，直接给出抓 Full Dump 的参数

判定为 minidump / 堆不可用后 **不要硬推泄漏结论**，把可执行建议一起给出：

```text
需要 Full Dump（当前 dump 无堆结构，!heap 系列无法使用）

A. 已能复现、可附加调试器（最省事，且句柄信息齐全）：
   cdb -p <PID> -c ".dump /ma C:\dumps\app-<时间戳>.dmp;q"
   泄漏必须两次：同一负载下间隔 5-15 分钟各抓一份，比较 !address -summary 与 !heap -s

B. 崩溃时自动抓 / 挂起时抓：
   procdump -ma -e 1 -w App.exe C:\dumps      # -e 1 = 首次异常即抓
   procdump -ma -h <PID> C:\dumps             # -h = 5 秒无响应即抓

C. 生产环境无人值守（WER 本地全转储）：
   HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\App.exe
     DumpFolder = REG_EXPAND_SZ  C:\dumps
     DumpType   = REG_DWORD      2     (2 = full)
     DumpCount  = REG_DWORD      3
   注意：WER 抓的 dump 不含句柄表，!handle 依旧不可用；要句柄分析只能走 A。

D. 只要能拿堆、不要全内存（体积小得多）：
   .dump /mfh C:\dumps\app.dmp     # /mf 全内存；/ma 等价 /mfFhut，最全
```

拿到 Full Dump 后回到 §7.1，按「两次快照」重做。

### 7.1 先证明是泄漏，不是高水位

单份 dump 的堆大小**不能**证明泄漏。至少要：

- 同一工作负载、同一阶段（预热完成后 vs 稳态）的**两次**快照，比较 `!address -summary` 的 `Heap`/`Private` 行；
- 或活进程的私有字节/句柄计数时间序列（PerfMon、`Get-Process`、任务管理器列）；
- 或明确说明「只有单快照，结论是候选」。

进程 uptime + 当前占用 ≠ 泄漏率。缓存、内存池、延迟释放都会让单点数值很大。

### 7.2 内存大头：`!address -summary` 与 `!heap -s`

```powershell
Invoke-Cdb -Dump $dmp -Sym $sym -Tag 'C1' -Commands '!address -summary;!heap -s'
```

取这几行即可，不要贴整张表：

```powershell
Show-Hits -Log $log -Pattern '^\s*(Free|Stack|Heap|Image|TEB|Other|PEB|<unknown>|MEM_PRIVATE|MEM_IMAGE|MEM_MAPPED)\s|^Heap\s+Flags|LFH Key' -First 18
```

判读（`<unknown>` 是不可读/不可映射区段，不是泄漏；`Free` 那一行是地址空间余量）：

- `Heap` 占比高 → 走堆分析（§7.3）。
- `MEM_PRIVATE` 高但 `Heap` 不大 → 不是 `new` 泄漏，查 `VirtualAlloc`/`MapViewOfFile`/`CreateFileMapping`/大块容器预留，以及第三方库的 arena。
- `Image`/`MEM_IMAGE` 高 → 模块多，通常不是泄漏，但要排除反复 `LoadLibrary` 不 `FreeLibrary`。
- `Mapped`/`MEM_MAPPED` 高 → 文件映射未释放（`QFile::map`、共享内存、SQLite/PDFium 缓存）。
- `Stack` 高 + 线程数暴涨 → 线程泄漏（`QThread` 未 `quit`+`wait`+`delete`），先数线程。

`!heap -s` 的真实列是 `Heap Flags Reserv Commit Virt Free List UCR Virt Lock Fast`（单位 k，**没有 busy 列**）：嫌疑堆 = `Commit` 最大、且与第二次快照同向增长的那个。`Free` 越接近 `Commit` 说明空闲越多。多个堆（进程堆 + `HeapCreate` 的私有堆 + 不同 flags）要分开看，别只盯第一行。

### 7.3 统计异常堆：`!heap -stat`

```text
!heap -stat -h <HeapHandle> -grp S 15
```

- 输出形状随堆类型而变：**LFH 堆**给 `Buckets info`（`Size Blocks Seg Empty Aff Distribution`）与 `Range (bytes) Busy Free Unused` 两张表；**非 LFH/普通 NT 堆**才是 `size / #blocks / total / (%)` 三列。
- `-grp S 15` 的 `MaxDisplay` 主要作用于后者；LFH 的桶表仍会整张输出（几十行），所以要重定向。
- 从 `Buckets info` 里读 top 5 的 `Size × Blocks`；`Range` 表里的 `Busy` 是块数、`Unused` 是浪费字节。**size × blocks** 才是量级；单个大块（如 4 MB 的 `QImage` 缓冲）与大数量小块（如 20 万 × 112 字节的节点）是两种完全不同的根因。
- 输出以 `Walking the heap ... ......` 开头，堆越大越慢（几秒量级），别误判成卡住。

需要看某个堆的全貌时用 `!heap -s <HeapHandle>`，仍然重定向。

### 7.4 抽样与类型还原（`!heap -flt` 已不可用）

**先记一个坑**：`!heap -flt s <size>` / `!heap -flt r <min> <max>` 在较新的 ext（实测 10.0.28000）**已被移除**，敲下去只会打印 `HEAPEXT: !heap invalid option flag` 加一整屏 help。按下面三步替代。

**第一步：按类型找实例（C++ 最直接，也最快）**

```text
x <模块>!<类型>*                       # 取 vftable 地址
s -q <起始> L?<长度> <vftable 地址>     # 在范围内搜该值，每个实例一行
```

- `x` 输出里找 ``模块!类型::`vftable'`` 那一行，地址形如 `00007ff6`1c0cef68`。
- `s -q` 每行是 `<对象地址>  <vftable>  <下一个 qword>`；**行数就是实例数**。
- 实测：33 MB 堆范围、20 万个对象，4 秒出结果。回答「这个类到底常驻多少个」比按尺寸猜可靠得多。
- 范围不知道就用 `!heap -s` 的堆地址与 `Reserv`(k) 换算成字节填 `L?`。

**第二步：按尺寸看条目（还不知道类型时）**

```text
!heap -hl <HeapHandle>       # 全部条目，含 LFH；必须重定向
```

真实行格式是 `地址: prevsize . size [flags] - busy (请求大小)`：

```text
00000228cfc70850: 00050 . 00110 [101] - busy (100)
```

按请求大小筛（十六进制）：

```powershell
Select-String -Path $log -Pattern '- busy \(60\)' | Select-Object -First 5
```

条目地址取自 `:` 之前；**x64 上 User 地址 = 条目地址 + 0x10**。开头那句 `HEAPEXT: Unable to get address of ntdll!RtlpHeapInvalidBadAddress` 是缺 ntdll 私有符号，无害。

**第三步：已知地址看细节**

```text
!heap -x <地址>                  # 命中哪个块、多大、busy 还是 free
!heap -i <地址> -h <HeapHandle>  # 该分配的详细信息（扩展支持时）
```

对拿到的地址做三件事：

```text
dq <User> L1        # 首 qword 是否指向模块 vftable → C++ 对象
ln <首 qword>       # 还原最派生类名，如 App!MainWindow::`vftable'
du <User>           # 按 UTF-16 读，识别窗口标题/文件路径/配置键
dc <User> L40       # 原始字节，看是否整块同一填充值
```

判读：

- **vftable 命中** → `ln` 得到类名。这是把匿名堆块变成「某个 C++ 类的实例」的关键一步，Qt 对象同样适用（``Qt6Core!QObject::`vftable'`` 或你的子类）。
- **`dc` 全是 `0xCD`**：Debug CRT 的未初始化填充，说明采样到的是刚分配未写的新块。
- **`dc` 全是 `0xDD` / `0xFE` / `0xF0`**：已释放填充（`0xFEEEFEEE`、`0xDDDDDDDD`），这块不是泄漏，是 UAF 线索（回 §5.4）。
- **`du` 有可读路径/标题** → 大概率是字符串或带名字的对象，顺着字符串找到业务概念（哪个窗口、哪个文件、哪个配置项）。
- 同一 size 桶里 `count` 巨大且 vftable 全是同一个类 → 直接给出「N 个 X 类实例常驻」的结论。

**反查持有者**（把「泄漏的对象」接到「谁还引用它」）：

```text
!heap -x <User> -v     # 在进程虚拟地址空间里搜指向该块的指针
```

`-v` 会给出指针所在地址，再 `dq`/`ln` 那个地址附近，往往能落到某个全局容器或单例字段上。这是从「对象」走到「代码」最有力的原生手段。

**泄漏检测器**：

```text
!heap -l          # 垃圾回收式扫描：仍 busy 却无人引用的块
```

真实输出（38 MB / 20 万块的 dump，实测 **258–346 秒**、日志约 22 MB）：

```text
Scanning VM ...
Scanning references from 200934 busy blocks (21 MBytes) ...
Entry             User              Heap              Segment               Size  PrevSize  Unused    Flags
00000228cfc83860  00000228cfc83870  00000228cfc70000  00000228cfc7b410        20      -            8  LFH;busy
200027 potential unreachable blocks were detected.
```

要点：

- 结论行是 **`potential unreachable blocks were detected`**（不是 "leaks detected"）；搜 `leaks detected` 会一无所获。
- `Flags` 是 `busy` 或 `LFH;busy`，**没有** `busy extra` 这种旧措辞。
- 统计「块数」直接数数据行（三列无 backtick 的地址开头），别数 `busy` 关键字。
- 4 分钟属于正常量级——别以为卡死；扫描期间别重复跑。
- 前提是**全内存 dump**（`.dump /ma`）。minidump 上没有完整的引用图，`!heap -l` 会把仍被引用的块误报为泄漏，结论只能标候选。

### 7.5 Qt 特有泄漏特征

| 形态 | 堆/栈特征 | 判定与修复方向 |
|---|---|---|
| `QObject` 子类无 `parent` 且从未析构 | 堆块首 qword 指向 ``Qt6Core!QObject::`vftable'`` 或子类 vftable；`d_ptr+0x10`（parent）为 0；同 size 桶 count 持续涨 | 建对象时给 `parent`，或持有 `QScopedPointer`/`std::unique_ptr`；窗口类注意 `Qt::WA_DeleteOnClose` |
| `connect` 的 lambda 捕获 `QSharedPointer` 造成环 | 同时存在 `QObject` 实例与 `std::shared_ptr` 控制块（`_Ref_count_base` 的 vftable）；引用计数不归零 | 捕获 `QWeakPointer`/`QPointer`，或让接收方不反向持有发送方；断开用 `QObject::disconnect`/`QMetaObject::Connection` |
| 自建图片缓存无上限 | 大批 size ≈ `w*h*4`（或 `w*h` 的 `QImage::Format_Indexed8`）的块，`dc` 是像素噪声 | 用 `QPixmapCache::setCacheLimit()` 限界，或给 `QCache` 设 `maxCost`，并验证淘汰真的发生 |
| `deleteLater` 从未投递 | 对象常驻，但线程栈上没有 `QEventLoop::exec` | 该线程没有事件循环（纯工作线程）：改成显式 `delete`，或把对象创建移到有循环的线程 |
| `QNetworkReply`/`QProcess`/`QFile` 未回收 | 句柄侧增长（见 §7.6），`File`/`Event` 类型计数上升 | `reply->deleteLater()`；`QProcess` 用 `finished` 后 `deleteLater`；`QFile` 用 RAII 作用域 |
| 全局静态容器只增不减 | 单例字段持有 `QHash<QString, ...>`，`!heap -x -v` 指回全局区 | 加容量上限与淘汰；把生命周期绑到窗口而不是进程 |

补充两条容易误判的：

- **Qt 自动断开连接**：接收者析构时 Qt 会断开指向它的连接，所以「没 disconnect」本身不构成泄漏。真正的泄漏是**反向持有**（sender 通过 shared_ptr 持有 receiver，或 lambda 捕获了 receiver 的强引用）。
- **`QString`/`QByteArray` 隐式共享**：浅拷贝不会泄漏，只有 `detach` 后的大缓冲才会长期驻留。看到重复内容的大块时，先确认是不是同一份数据的多个 detach。

### 7.6 句柄泄漏：`!handle` 的真实能力与限制

```text
!handle 0 f                 # 全部句柄，含类型/名称（重定向）
!handle 0 f File            # 按类型过滤：Event/File/Section/Mutant/Thread/Process/Key/Timer/Desktop
```

聚合统计（回显只留 top 15）：

```powershell
Select-String -Path $log -Pattern '^\s+Type\s+(\w+)\s*$' |
  ForEach-Object { $_.Matches[0].Groups[1].Value } |
  Group-Object | Sort-Object Count -Descending | Select-Object -First 15
```

**关键限制（很多教程漏掉）**：`!handle` 在用户态 dump 上**默认不可用**，除非抓 dump 时带上了句柄信息（`.dump /ma`，该选项等价 `/mfFhut`，已含 `h`；或至少 `.dump /mh`）。用 WER、任务管理器或普通 `procdump -ma` 抓的 dump 上，`!handle` 会报无法读取句柄表。看到这个错误时，正确结论是「本 dump 未包含句柄表」，而不是「没有句柄泄漏」。

可行的两种取证路径：

1. **带调试器抓**：`cdb -p <PID> -c ".dump /ma C:\dumps\app.dmp;q"`（在问题状态下执行）。`/ma` 等价 `/mfFhut`，已含句柄数据，`!handle` 才有内容；内存不可读时改用 `/mA`（忽略读取失败继续生成）。
2. **活进程侧计数**：`(Get-Process -Id <PID>).HandleCount` 采时间序列；句柄数单调上升 + `!handle` 某个 `Type` 的 `Name` 大量重复，即可定位。

**关于 GDI/USER 句柄的重要纠正**：`HDC`、`HBITMAP`、`HBRUSH`、`HWND` **不在内核句柄表里**（GDI 句柄在 session 级 GDI 句柄表，USER 句柄在 win32k 的 USER 对象表），所以 `!handle 0 f` **看不到它们**。要排查 GDI/USER 泄漏，用活进程计数：

```powershell
Add-Type -Namespace W -Name G -MemberDefinition @'
[DllImport("user32.dll")] public static extern uint GetGuiResources(IntPtr hProcess, uint uiFlags);
'@
$p = Get-Process -Name App -ErrorAction Stop
"GDI=" + [W.G]::GetGuiResources($p.Handle, 0) + " USER=" + [W.G]::GetGuiResources($p.Handle, 1)
```

Qt 侧常见的 GDI/USER 泄漏点：`QPainter` 未 `end()` 就析构设备、`QPixmap` 与 `QImage` 频繁互转的临时缓存、`GetDC` 未 `ReleaseDC`、`CreateCompatibleDC` 未 `DeleteDC`、`HBITMAP` 未 `DeleteObject`、`CreateWindowEx` 的窗口未 `DestroyWindow`。这些只能靠计数 + 代码审查坐实，dump 里给不出分配栈。

`!htrace` 仅在**事先** `!htrace -enable`（或带 `-vf` 启动）时才有栈；对事后 dump 无效，不要承诺能还原句柄分配点。

### 7.7 能力边界（必须写进报告）

- **没有分配栈**：dump 里通常不含每次 `new`/`HeapAlloc` 的调用栈（除非 page heap / UMDH / ETW 已开启）。要拿到分配点，需在复现环境用 UMDH（`gflags` 开 `ust` + `umdh -p:<pid>` 快照对比）或 ETW 的 heap provider。
- **符号不全**：Qt 无私有符号时，`QObject` 内部字段只能按 §5.5 的偏移读，且必须注明「布局随 Qt 版本/编译器变化，以本地源码为准」。
- **单快照不定量**：泄漏率、增长趋势必须两个时间点；说清采样间隔与负载。

### 7.8 场景 C 完成判据

- 已区分 `Heap` / `Private` / `Image` / `Mapped` / `Stack` 的主因，而不是笼统说「内存涨」。
- 嫌疑堆有 handle、size 桶、count、total 四项数据。
- 抽样至少还原出一种类型（vftable → 类名）或一条特征字符串。
- Qt 对象泄漏给出了 parent/owner/连接三选一的机制解释。
- 句柄结论注明 dump 是否带句柄表；GDI/USER 结论注明用的是计数而非 `!handle`。

## 8. 根因方法论（与命令同等重要）

### 8.1 证据阶梯（从强到弱）

1. dump 里的故障指令/异常参数/资源持有者与等待者（实测）。
2. 匹配的符号与构建对应的源码。
3. 同一故障的分配/释放历史、Page Heap、锁序、ETW 记录。
4. 受控复现与插桩。
5. 模式经验——**只能作为假设**。

不得声称执行了未执行的命令、读了未读的源码、拿到了不存在的产物。

### 8.2 五阶段

1. **OBSERVE**：dump 类型、架构、符号、异常码、栈、寄存器、线程/资源状态，以及缺什么。
2. **HYPOTHESIZE**：给出一个具体主机制 + 至少一个备选（如「UAF」vs「越界写」vs「跨线程」）。
3. **TEST**：找出能区分两者的直接证据（`!heap -x`、vftable 归属、线程 ID）。
4. **EVALUATE**：分别记录支持、矛盾、缺失的证据。
5. **CONCLUDE or PIVOT**：命名被违反的不变量并给验证方案；证据不足就停在候选。

「没有证据」不等于「证据表明没有」。

### 8.3 置信度与修复置信度分开给

| 情形 | 要求 |
|---|---|
| 诊断置信度 ≥ 0.80 且修复路径本次已读源码 | 可给最终结论，`fix_code_path_coverage: read-this-session` |
| 修复路径未在本次读到，仅有符号/反汇编支撑 | `symbol-or-disassembly`，置信度 ≤ 0.89 |
| 只有模式匹配 | `pattern-only`，结论标 `candidate-pending-verification` |
| 完全没看过修复路径 | `not-read`，不给修复代码，只给验证计划 |

不要为了让表格好看而调高数值；低置信度是合法结论。

### 8.4 触发验证闸门

- 在 dump/反汇编/源码/复现中确认**触发条件**，再称「已修复」。
- 命名被违反的不变量：生命周期归属、线程亲和性、边界、锁序、引用计数。
- 区分**检测者**与**写入者/释放者**（堆损坏、双重释放、UAF 必做）。
- 修复必须恢复不变量，而不是消除复现器（关断言、加大缓冲、加 `try/catch` 吞掉）。
- 不要凭 `MODULE_NAME` 或桶名定罪某个模块。

### 8.5 排查顺序（没有时间线时的因果回溯）

顺序总则：**先定类别 → 再定个体 → 再定机制 → 最后落代码**。反过来（先怀疑某段代码、再找证据凑）是返工的主因。

| 步 | 要回答的问题 | 用什么定 |
|---|---|---|
| 1 定类别 | 崩溃 / 挂起 / 泄漏（可叠加） | `.lastevent`、`.exr -1`、`.dumpdebug`、`!analyze -v`（只作线索） |
| 2 定个体 | 哪个线程 / 哪个堆 / 哪种句柄 | `~*k` 聚类（§3.5）、`!runaway`、`!heap -s`、`!handle` 类型聚合 |
| 3 定机制 | 生命周期 / 线程亲和 / 边界 / 锁序 / 引用计数 | `!heap -x`、`!cs -l -o`、vftable、`!teb` |
| 4 落代码 | 哪一行、哪条不变量被破坏 | Call Site 行号 → §3.4 读源码 → 反汇编确认 |

dump 只有「结果」，没有时间线。逼近「最早变异点」靠三件替代物（优先级从高到低）：

1. **两次快照差分**：泄漏看增长量；挂起看是否有进展（两次 `~*k` 是否同一批线程停在同一批帧）。
2. **分配/释放历史**：page heap（`!heap -p -a`）、UMDH（`umdh -p:<pid>` 两次 diff）、ETW heap provider。
3. **源码不变量推理 + 反汇编**：先确定合法边界与所有权，再判断谁越过了它。

`!analyze -v` 的桶名、`MODULE_NAME`、`Probably caused by` 一律只用于**缩短候选集**，不进入结论。

## 9. 报告模板

结论先写，命令与原始输出不进正文（必要片段摘 3–5 行即可，且注明已过滤）。

```markdown
## 1. 结论
（一句话：哪个不变量被谁破坏，导致什么现象；或「候选，待验证」）

## 2. 证据
- dump 类型/架构/符号状态：
- 异常码或挂起依据：
- 业务帧：模块!符号+偏移（源码行）
- 关键内存/锁/句柄数据（≤ 5 条）

## 3. 根因链
A 处创建/持有 → B 处释放或越界 → C 处检测到（检测点 ≠ 写入点）

## 4. 修复
代码改动要点 + 回归验证方式
fix_confidence / fix_code_path_coverage

## 5. 备选假设与否证
H1 …（用什么证据排除）
H2 …

## 6. 未获取的证据与限制
（无分配栈 / 无 page heap / Qt 无私有符号 / dump 不含句柄表 / 仅单快照）
```

需要机器可读摘要时追加：

```yaml
diagnosis_status: confirmed | candidate-pending-verification
scenario: A-crash | B-hang | C-leak
root_cause: "<一句话>"
confidence: 0.0
fix_confidence: 0.0
fix_code_path_coverage: read-this-session | symbol-or-disassembly | pattern-only | not-read
missing_evidence: []
```

## 10. 反模式（出现即返工）

- 不 `!ecxr` 就直接 `k`，把「当前线程」当崩溃线程。
- 把 `!analyze -v` 的 `Probably caused by` 当根因。
- 把堆管理器的检测点当写入点（`0xC0000374` 尤其）。
- 单快照断言「内存泄漏」或给出泄漏速率。
- 用 `!handle` 解释 GDI/USER 句柄（看不到），或对无句柄表的 dump 下「无句柄泄漏」结论。
- 声称从 dump 里拿到了分配栈（除非 page heap/UMDH/ETW 已开）。
- 裸跑 `~*k`、`!heap -stat`、`!handle 0 f` 把上下文冲掉。
- 假定 `~0` 一定是 GUI 线程。
- 声称读过源码却没读，或用符号名猜 C++ 类型（用 vftable 坐实）。
- 修复= 加判空/加锁粒度更大的锁/吞异常。

## 11. 指令速查

| 目的 | 命令 | 输出处理 |
|---|---|---|
| 首轮归一化 | `.lastevent;.effmach;.exr -1;lm` | 直接回显 |
| dump 能力自检 | `.dumpdebug;!address -summary;!heap -s` | 重定向，取 `Mini ?Dump\|Stream \d+: type` |
| 切异常上下文 | `.exr -1;.ecxr;r;kn 20` | 直接回显（单线程） |
| 故障帧局部变量 | `.ecxr;.frame <N>;dv /t /v` | 直接回显 |
| 帧寄存器 | `.ecxr;.frame /r <N>` | 直接回显 |
| 崩溃归因线索 | `!analyze -v` | 重定向 + 正则取 `EXCEPTION_CODE\|FAULTING_IP` |
| 挂起分析 | `!analyze -v -hang` | 重定向 |
| 全线程栈 | `~*k 20` | **必重定向** + 等待帧过滤 |
| 线程栈聚类 | 见 §3.5 | 重定向后按 top3 业务帧聚合 top10 |
| 高 CPU 线程 | `!runaway` | 重定向，取时间最大 |
| 切换到某线程 | `~~[<TID>]s` 或 `~<n>s`（`!cs` 直接给 `~2s`） | 随后 `kn 20` |
| 临界区 | `!cs -l -o`（首选）/ `!locks` | 重定向；为空要说明限制 |
| 内存大头 | `!address -summary` | 重定向，取 Usage/Type 两张表 |
| 堆概况 | `!heap -s` | 重定向，`Commit` 最大的堆 |
| 堆统计 | `!heap -stat -h <h> -grp S 15` | 重定向；LFH 会整表输出 |
| 全量堆条目（`-flt` 已移除） | `!heap -hl <h>` | **必重定向**，按 `- busy (60)` 筛 |
| 按类型数实例 | `x <模块>!<类型>*` → `s -q <范围> <vftable>` | 结果行数即实例数 |
| 类型还原 | `dq <addr> L1` + `ln <qword>` | 直接回显 |
| 块归属 | `!heap -x <addr> -v` | 重定向，取前几条引用 |
| 泄漏扫描 | `!heap -l` | **必重定向**，数数据行，认 `potential unreachable blocks` |
| 堆损坏验证 | `!heap -triage` | 重定向 |
| 页堆历史 | `!heap -p -a <addr>` | 重定向 |
| 特征串搜索（minidump 兜底） | `s -su <start> L?<len> "文本"` | 必重定向，先限定范围 |
| 源码行号 → 读源码 | 见 §3.4 | 必须读本地文件，未读则降置信度 |
| 句柄（需 `/ma` 或 `/mh`） | `!handle 0 f [Type]` | **必重定向** + 按 Type 聚合 |
| GDI/USER 计数 | `GetGuiResources`（活进程） | 直接回显两个整数 |
| 线程栈边界 | `!teb` | 取 StackBase/StackLimit |
| 最后错误 | `!gle` | 直接回显 |
| 脚本加速（可选） | `scripts\cdb-chain.ps1 -Chain <name>` | 见 §3.6；回显已限行、日志已自动删除 |

清理：每轮结束 `Remove-Item <log> -Force`，只把结论留在对话里。
