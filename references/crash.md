# 崩溃场景（原 SKILL.md §5）

> 本文件是 `windows-dump-analysis` 的手册《崩溃场景（原 SKILL.md §5）》，涵盖异常上下文、业务帧、指针与生命周期、Qt 专项、堆损坏分支；章节号沿用原 SKILL.md 编号，方便与入口、历史记录和报告对照。
> 入口与环境/铁律/命令链见 [`../SKILL.md`](../SKILL.md)；结论档位见 [`method.md`](method.md)；报告格式见 [`report.md`](report.md)。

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

`!analyze -v` 可以跑（实测 260 行），但按 SKILL.md §2.1 重定向，只取这几行：

```powershell
Show-Hits -Log $log -Pattern '^(EXCEPTION_CODE|EXCEPTION_PARAMETER|ExceptionAddress|READ_ADDRESS|WRITE_ADDRESS|FAULTING_IP|FAULTING_SOURCE_FILE|FAULTING_SOURCE_LINE_NUMBER|SYMBOL_NAME|MODULE_NAME|FAILURE_BUCKET_ID|STACK_TEXT)' -First 14
```

注意键名实况：异常码是 `EXCEPTION_CODE_STR: c0000005`（不是 `EXCEPTION_CODE`），地址是混合大小写的 `ExceptionAddress:`，另外 `FAILURE_BUCKET_ID`、`SYMBOL_NAME`、`FAULTING_SOURCE_FILE` + `FAULTING_SOURCE_LINE_NUMBER` 都直接可用——后者能省掉 SKILL.md §3.4 里从栈文本刮行号那一步。

### 5.2 异常码判定表

| 异常码 | 含义 | 下一步 |
|---|---|---|
| `0xC0000005` | 访问冲突。参数 0 = 读(0)/写(1)/执行(8)，参数 1 = 访问地址 | §5.3、§5.4 |
| `0xC0000374` | 堆损坏（堆管理器检测到） | §5.4 堆损坏分支 |
| `0xC0000409` | fail-fast。子码：`0` 老式 GS 溢出、`2` 栈 cookie 被改写、`3` 堆链表损坏、`7` = `FAST_FAIL_FATAL_APP_EXIT`（`abort`、未捕获 C++ 异常走到 `std::terminate`）、`8` 范围检查（`/RTC`） | 按子码分流：栈越界 / 堆损坏 / 异常未捕获 |
| `0xC00000FD` | 栈溢出 | `!teb` 看 StackLimit，`k 60` 找重复递归环 |
| `0xE06D7363` | MSVC C++ 异常未捕获（`throw` → `terminate`） | 取抛出的对象类型，见下 |
| `0x80000003` | 断点：`Q_ASSERT`、`__debugbreak`、`DebugBreak()`；**也可能是附加调试器抓 dump 留下的断点记录** | 先看栈上有没有 `DbgBreakPoint`+`DbgUiRemoteBreakin`：有则说明「这是抓取手段」，不是程序断言 |
| `0xC0000017` / `0x8007000E` | 内存/提交耗尽 | 转 leak.md §7，先证明耗尽而非泄漏 |

`0xE06D7363` 取 C++ 异常对象类型（纯原生，不需要任何托管扩展）：

```text
.exr -1                       # 记下 Parameter[1]（异常对象地址）与 Parameter[2]（ThrowInfo）
dps <Parameter[1]> L4         # 首 qword 是 vftable
ln <该 qword>                 # → msvcp140!std::runtime_error::`vftable' 之类，类名直接出来
```

### 5.3 定位首个非系统/非 Qt 核心框架的业务栈帧

用 SKILL.md §2.3 的第 3 个片段过滤掉 `ntdll`/`KERNELBASE`/`ucrtbase`/`vcruntime`/`msvcp140` 与 `Qt6Core|Qt6Gui|Qt6Widgets` 后，**第一个残留帧就是业务代码**，记录 `模块!符号+偏移` 与源码行（有 `-lines` 时）。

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
- `parent == 0`：无父对象——泄漏候选（leak.md §7.5），也可能是本该由 `deleteLater` 回收。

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
