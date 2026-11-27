# 报告模板（原 SKILL.md §9）

> 本文件是 `windows-dump-analysis` 的手册《报告模板（原 SKILL.md §9）》，涵盖结论先行的 6 节模板与机器可读摘要字段；章节号沿用原 SKILL.md 编号，方便与入口、历史记录和报告对照。
> 入口与环境/铁律/命令链见 [`../SKILL.md`](../SKILL.md)；结论档位见 [`method.md`](method.md)；报告格式见 [`report.md`](report.md)。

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
结论档位（仅诊断/候选修复/已确认修复） + fix_code_path_coverage

## 5. 备选假设与否证
H1 …（用什么证据排除）
H2 …

## 6. 未获取的证据与限制
（无分配栈 / 无 page heap / Qt 无私有符号 / dump 不含句柄表 / 仅单快照）
```

需要机器可读摘要时追加：

```yaml
diagnosis_tier: 仅诊断 | 候选修复 | 已确认修复
scenario: A-crash | B-hang | C-leak
root_cause: "<一句话；仅诊断档位写候选机制>"
fix_code_path_coverage: read-this-session | symbol-or-disassembly | pattern-only | not-read
blocking_evidence: []      # 阻断升档的缺失证据，见 method.md §8.3
missing_evidence: []
```
