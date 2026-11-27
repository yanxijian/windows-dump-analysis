# 指令速查（原 SKILL.md §11）

> 本文件是 `windows-dump-analysis` 的手册《指令速查（原 SKILL.md §11）》，涵盖命令 → 输出处理方式的一页速查；章节号沿用原 SKILL.md 编号，方便与入口、历史记录和报告对照。
> 入口与环境/铁律/命令链见 [`../SKILL.md`](../SKILL.md)；结论档位见 [`method.md`](method.md)；报告格式见 [`report.md`](report.md)。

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
| 线程栈聚类 | 见 SKILL.md §3.5 | 重定向后按 top3 业务帧聚合 top10 |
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
| 源码行号 → 读源码 | 见 SKILL.md §3.4 | 必须读本地文件；未读则按 method.md §8.3 降档位 |
| 句柄（需 `/ma` 或 `/mh`） | `!handle 0 f [Type]` | **必重定向** + 按 Type 聚合 |
| GDI/USER 计数 | `GetGuiResources`（活进程） | 直接回显两个整数 |
| 线程栈边界 | `!teb` | 取 StackBase/StackLimit |
| 最后错误 | `!gle` | 直接回显 |
| 脚本加速（可选） | `scripts\cdb-chain.ps1 -Chain <name>` | 见 SKILL.md §3.6；回显已限行、日志已自动删除 |

清理：每轮结束 `Remove-Item <log> -Force`，只把结论留在对话里。
