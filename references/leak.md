# 内存与句柄泄漏（原 SKILL.md §7）

> 本文件是 `windows-dump-analysis` 的手册《内存与句柄泄漏（原 SKILL.md §7）》，涵盖minidump 分支、泄漏与高水位区分、堆统计与抽样、Qt 泄漏、句柄能力边界；章节号沿用原 SKILL.md 编号，方便与入口、历史记录和报告对照。
> 入口与环境/铁律/命令链见 [`../SKILL.md`](../SKILL.md)；结论档位见 [`method.md`](method.md)；报告格式见 [`report.md`](report.md)。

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
2. **全线程栈聚类**（SKILL.md §3.5）：minidump 的线程栈是完整的，这条路性价比最高。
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
- **`dc` 全是 `0xDD` / `0xFE` / `0xF0`**：已释放填充（`0xFEEEFEEE`、`0xDDDDDDDD`），这块不是泄漏，是 UAF 线索（回 crash.md §5.4）。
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
- **符号不全**：Qt 无私有符号时，`QObject` 内部字段只能按 crash.md §5.5 的偏移读，且必须注明「布局随 Qt 版本/编译器变化，以本地源码为准」。
- **单快照不定量**：泄漏率、增长趋势必须两个时间点；说清采样间隔与负载。

### 7.8 场景 C 完成判据

- 已区分 `Heap` / `Private` / `Image` / `Mapped` / `Stack` 的主因，而不是笼统说「内存涨」。
- 嫌疑堆有 handle、size 桶、count、total 四项数据。
- 抽样至少还原出一种类型（vftable → 类名）或一条特征字符串。
- Qt 对象泄漏给出了 parent/owner/连接三选一的机制解释。
- 句柄结论注明 dump 是否带句柄表；GDI/USER 结论注明用的是计数而非 `!handle`。
