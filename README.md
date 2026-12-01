# 离线安全启动 A/B 槽回滚边界审计器

为固件发布台编写的**离线**审计器：输入由测试构造（镜像目录、两槽初始状态、
事件流），审计器重放事件流，裁决每次试启动/健康证明/确认/豁免/断电恢复是否合法，
输出完整状态追踪、每次拒绝的机器可读原因，以及检查点验证能力。

仅依赖 Python 3.10+ 标准库，无第三方依赖。

## 目录结构

```
secureboot_audit/
  model.py       数据模型：镜像/引用/事件/输入束、RejectReason、规模常量、序列化
  engine.py      核心引擎：状态分层、回滚边界、豁免裁决、断电恢复、检查点
  reference.py   2 镜像/6 事件独立参考实现（平铺变量、手写分派，与引擎不同构）
tests/
  crosscheck.py       7 条手工 2 镜像/6 事件轨迹的逐步对拍
  fuzz_crosscheck.py  300 条随机轨迹 × 6 步 = 1800 次差分比对（固定种子可复现）
  test_audit.py       23 个 unittest 场景测试
demo/
  demo_audit.py       三大重点场景端到端走读（中文输出）
run_tests.ps1 / run_tests.bat   一键运行
```

## 运行

```powershell
$env:PYTHONIOENCODING="utf-8"
python -I -B tests\crosscheck.py      # 逐步对拍
python -I -B tests\fuzz_crosscheck.py # 随机差分
python -I -B tests\test_audit.py      # 单元测试
python -I -B demo\demo_audit.py       # 场景演示
```

`-I` 隔离模式：审计器处理的输入是测试构造的不可信数据，隔离模式保证脚本目录
之外不会被同名模块（如 planted `json.py`）污染。

## 规模约束

| 约束 | 上限 | 实现位置 |
| --- | --- | --- |
| 镜像数 | 6 | `model.MAX_IMAGES`，`AuditInput.validate()` |
| 事件数 | 18 | `model.MAX_EVENTS`，`AuditInput.validate()` |
| 恢复切点 | 4 | `model.MAX_RECOVERY_CUTPOINTS`，`inject_power_loss()` |

参考实现另行限制为 2 镜像 / 6 事件（`reference.py`），超出直接报错。

## 状态模型

### 持久状态（断电不丢）

| 状态 | 含义 | 何时改变 |
| --- | --- | --- |
| `boot_attempts` | 启动尝试数（只计成功放行的试启动） | 试启动接受时 +1 |
| `last_confirmed` | 最后确认镜像（image_id, build, digest） | 仅 `ConfirmEvent` 落定时 |
| `min_gen` | 持久最低安全代数（回滚边界） | **仅确认落定后**提高，只升不降 |
| `slots[].confirmed/bootable` | 槽确认标记、可启动标记 | 刷写清除确认；恢复可置不可启动 |
| `active_slot` | 当前运行槽，唯一合法恢复目标 | 仅确认落定时切换 |
| `exemptions[]` | 豁免的授予/撤回/消费全生命周期 | 对应事件，消费即持久记账 |
| `bricked` | 不可恢复状态 | 恢复裁决无合法回退目标 |

### 易失状态（断电即失）

* `candidate`：当前试启动（槽、引用、build、本次启动 seq、豁免 id、成功标记）；
* `slots[].marked_success`：候选已标成功但确认尚未落定。

`AuditorState.snapshot()` 生成检查点时显式丢弃全部易失字段。

## 裁决规则（按检查顺序）

### 试启动 `TrialBootEvent`

1. 槽非空且引用可解析；同号换摘要（build 命中、digest 不符）→ `digest_mismatch`；
2. 槽可启动（恢复流程可能已置 `bootable=False`）；
3. 声称序号 `seq == boot_attempts + 1` → 否则 `trial_seq_mismatch`；
4. 验签结论必须为批准 → 否则 `signature_not_approved`（豁免也救不回未批准镜像）；
5. `security_gen < min_gen` 构成回滚，进入豁免裁决；
6. 放行后记一次尝试；若使用豁免，豁免**当场持久消费**（单次启动，断电也不能复用）。

### 豁免裁决（使用点按事件顺序）

匹配同一镜像引用的全部豁免中，只要还有一张未撤回、未消费、未过期即放行
（取最早授予者）；全部不可用时按 **撤回 > 过期 > 已消费** 的优先级报告原因。

### 健康证明 `HealthEvent`

必须同时绑定三要素，任一不符分别报 `health_slot_mismatch /
health_build_mismatch / health_seq_mismatch`；无在途试启动报 `no_active_trial`。

### 确认 `ConfirmEvent`

必须存在已成功（健康证明通过）的候选且槽匹配。确认落定后：写 `last_confirmed`、
切 `active_slot`、**然后才允许抬高 `min_gen`**；低代数镜像确认不会降低边界。

### 断电恢复（从原输入重放判明，不依赖外部状态）

* 无在途候选 → 普通重启；
* 候选槽就是当前运行槽（刷写覆盖了运行镜像）→ 旧镜像已不存在，砖化
  （`old_slot_not_confirmed`）；
* 无已确认运行槽 → 砖化（`no_confirmed_slot`）；
* 候选在另一槽 → 校验运行槽镜像 `security_gen >= min_gen`：
  - 通过：回运行槽，候选槽置不可启动、清除在途候选（可恢复，`fell_back=True`）；
  - 不通过：砖化（`old_slot_below_min_gen`）。

切点注入 `inject_power_loss(after_index)` 与显式 `PowerLossEvent` 走同一恢复函数，
语义等价；切点总数上限 4。

### 检查点验证

`checkpoint(i)` 在事件 i 后取持久快照并计算 SHA-256 指纹；
`verify_checkpoint(cp)` 先核指纹（检出篡改/损坏），再用**全新审计器从原输入
重放到同一位置**与检查点状态对拍（检出指纹伪造）。

## 拒绝原因一览

见 `model.RejectReason`，全部为稳定字符串编码（`signature_not_approved`、
`digest_mismatch`、`rollback_below_min_gen`、`exemption_consumed` 等），
演示脚本 `demo/demo_audit.py` 内含编码 → 中文说明对照表。

## 对拍方法

引擎与参考实现刻意不同构（dataclass 状态机 vs 平铺变量手写分派），通过
`comparable_state()` / `comparable_decisions()` 输出归一化结构，**每处理一个
事件立即比对一次**：

* 手工 7 条轨迹覆盖正常路径、同号换摘要、豁免过期/撤回/消费、确认窗口断电；
* 随机 300 条轨迹（种子 `20261202`）随机化镜像批准位、槽初始确认状态、
  初始 `min_gen`、事件排列与不存在的摘要，共 1800 次逐步比对，零分歧。

## 重点场景对应

| 题目要求 | 覆盖位置 |
| --- | --- |
| 同号换摘要 | `tests/test_audit.py::SameDigestSwapTests`、演示场景 1、对拍 B/C |
| 确认窗口断电 | `ConfirmationWindowPowerLossTests`（显式事件 + 切点等价）、演示场景 2、对拍 G |
| 紧急回退后普通重启 | `EmergencyRollbackTests`、演示场景 3、对拍 D/F |
| 过期/撤回/消费按序裁决 | `EmergencyRollbackTests::test_expired_revoked_ordering` 等、对拍 E |
| 代数仅确认后提高、只升不降 | `test_confirm_low_gen_never_lowers_boundary`、18 事件容量测试 |
| 砖化判定 | `BrickTests` 三个用例 |
| 检查点验证/篡改检出 | `CheckpointTests` |
