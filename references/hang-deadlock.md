# 卡死与死锁（原 SKILL.md §6）

> 本文件是 `windows-dump-analysis` 的手册《卡死与死锁（原 SKILL.md §6）》，涵盖挂起判定、线程分类、主线程状态、锁与等待图、Qt 事件循环与协程持锁；章节号沿用原 SKILL.md 编号，方便与入口、历史记录和报告对照。
> 入口与环境/铁律/命令链见 [`../SKILL.md`](../SKILL.md)；结论档位见 [`method.md`](method.md)；报告格式见 [`report.md`](report.md)。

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
- 结论只能到「临界区覆盖了挂起点」这一层，靠 SKILL.md §3.4 读源码坐实 acquire 与 release 之间的每个挂起点。

修复形态：锁内只取快照（带版本号），出锁后 await，恢复后重新校验版本与生命周期。换 `recursive_mutex` 或 `shared_mutex` 并不能解决挂起期间的归属问题。

**TTD 的边界**：`.run` 录制能回答「谁先改了这块内存」，但它不是 dump。本技能的批处理骨架按 dump 设计，遇到 `.run` 要先确认当前 cdb 版本是否支持 TTD 回放（`!tt.index`）；不支持就明确说明要另开录制环境（会改变时序、占大量磁盘），不要拿 dump 假装有时间线。

### 6.6 场景 B 完成判据

- 已说明「挂起」的依据（`.lastevent` + 无异常上下文 + 无进展）。
- 主线程状态已判定：事件循环内 / 外 / 嵌套。
- 若声称死锁：给出了闭合的等待边与每边的 TID、对象地址。
- 若声称死循环：给出 `!runaway` 数值与无等待帧的栈证据。
- 缺失的锁信息（`!locks` 为空、无 WCT）已写明，而不是当成「无锁问题」。
