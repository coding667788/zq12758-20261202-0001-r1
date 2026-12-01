"""端到端演示：同号换摘要、确认窗口断电、紧急回退后普通重启。

运行：python -I -B demo/demo_audit.py
"""
from __future__ import annotations

import sys
from pathlib import Path

# 让 Windows 控制台正确显示中文（无此设置时仅影响展示，不影响裁决）
try:
    sys.stdout.reconfigure(encoding="utf-8")
except (AttributeError, ValueError):
    pass
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from secureboot_audit.model import (  # noqa: E402
    AuditInput,
    ConfirmEvent,
    FlashEvent,
    GrantExemptionEvent,
    HealthEvent,
    Image,
    ImageRef,
    PowerLossEvent,
    RejectReason,
    RevokeExemptionEvent,
    SlotInit,
    TrialBootEvent,
)
from secureboot_audit.engine import SecureBootAuditor  # noqa: E402

FW = "fw"

# 拒绝原因编码 -> 中文说明
REASON_CN = {
    RejectReason.UNKNOWN_IMAGE.value: "镜像目录中找不到该构建",
    RejectReason.DIGEST_MISMATCH.value: "同号换摘要：构建号相同但清单摘要对不上",
    RejectReason.SIGNATURE_NOT_APPROVED.value: "验签结论为不批准",
    RejectReason.SLOT_EMPTY.value: "槽位为空",
    RejectReason.SLOT_NOT_BOOTABLE.value: "槽位已被恢复流程标记不可启动",
    RejectReason.TRIAL_SEQ_MISMATCH.value: "试启动序号与既有尝试数不衔接",
    RejectReason.ROLLBACK_BELOW_MIN_GEN.value: "安全代数低于持久最低代数",
    RejectReason.NO_MATCHING_EXEMPTION.value: "无匹配的紧急豁免",
    RejectReason.EXEMPTION_REVOKED.value: "豁免已撤回",
    RejectReason.EXEMPTION_EXPIRED.value: "豁免已过期",
    RejectReason.EXEMPTION_CONSUMED.value: "豁免已被单次启动消费",
    RejectReason.NO_ACTIVE_TRIAL.value: "没有在途试启动",
    RejectReason.HEALTH_SLOT_MISMATCH.value: "健康证明绑定的槽不符",
    RejectReason.HEALTH_BUILD_MISMATCH.value: "健康证明绑定的构建号不符",
    RejectReason.HEALTH_SEQ_MISMATCH.value: "健康证明绑定的启动序号不符",
    RejectReason.NO_PENDING_CONFIRMATION.value: "没有已成功待确认的候选",
    RejectReason.CONFIRM_SLOT_MISMATCH.value: "确认槽与候选槽不符",
    RejectReason.OLD_SLOT_NOT_CONFIRMED.value: "旧槽未确认，无法回退",
    RejectReason.OLD_SLOT_BELOW_MIN_GEN.value: "旧槽代数低于持久边界，无法回退",
    RejectReason.NO_CONFIRMED_SLOT.value: "设备已不可恢复（砖化）",
}


def R(build: int, digest: str) -> ImageRef:
    return ImageRef(FW, build, digest)


def print_trace(auditor: SecureBootAuditor, title: str) -> None:
    print(f"\n{'=' * 72}\n{title}\n{'=' * 72}")
    for d in auditor.decisions:
        verdict = "接受" if d.accepted else "拒绝"
        reason = ""
        if not d.accepted:
            reason = f"  原因={d.reason}（{REASON_CN.get(d.reason, d.reason)}）"
        print(f"  [{d.index}] tick={d.tick:<2} {d.kind:<14} {verdict}{reason}")
        if d.detail:
            print(f"        └ {d.detail}")
    st = auditor.state
    print(f"  -- 最终状态: 尝试数={st.boot_attempts}  min_gen={st.min_gen}  "
          f"砖化={st.bricked}")
    print(f"     最后确认={st.last_confirmed}")
    for slot in ("A", "B"):
        sr = st.slots[slot]
        print(f"     槽{slot}: ref={sr.ref} 确认={sr.confirmed} "
              f"可启动={sr.bootable} 待确认成功标记={sr.marked_success}")
    for ex in st.exemptions.values():
        print(f"     豁免{ex.exemption_id}: 撤回={ex.revoked} 消费={ex.consumed} "
              f"过期点={ex.expires_at}")
    for rec in auditor.recoveries:
        where = "显式断电" if rec.cutpoint is None else f"切点(事件{rec.cutpoint}后)"
        if rec.recoverable:
            how = "回退旧槽 " + rec.old_slot if rec.fell_back else "普通重启"
            print(f"     恢复@{rec.tick}（{where}）: 可恢复，{how}")
        else:
            print(f"     恢复@{rec.tick}（{where}）: 不可恢复，原因={rec.reason}")


def scenario_same_digest_swap() -> SecureBootAuditor:
    print("\n\n########## 场景 1：同号换摘要 ##########")
    images = [
        Image(FW, 10, "d10", 1, approved=True),
        Image(FW, 10, "d10-evil", 1, approved=False),  # 同 build 不同摘要，未批准
    ]
    events = [
        FlashEvent("A", R(10, "d10")),
        TrialBootEvent("A", 1),
        HealthEvent("A", 10, 1),
        ConfirmEvent("A"),                                  # min_gen 升到 1
        FlashEvent("A", R(10, "d10-evil")),                 # 同号换摘要刷入
        TrialBootEvent("A", 2),                             # 验签拒绝
    ]
    auditor = SecureBootAuditor(AuditInput(images, events)).run()
    print_trace(auditor, "同号换摘要：未批准摘要不得试启动，边界与尝试数不变")
    assert auditor.decisions[5].reason == RejectReason.SIGNATURE_NOT_APPROVED.value
    assert auditor.state.min_gen == 1 and auditor.state.boot_attempts == 1
    return auditor


def scenario_confirmation_window_power_loss() -> SecureBootAuditor:
    print("\n\n########## 场景 2：确认窗口断电 ##########")
    images = [
        Image(FW, 11, "d11", 2, approved=True),
        Image(FW, 12, "d12", 3, approved=True),
    ]
    slots = {"A": SlotInit(R(11, "d11"), confirmed=True), "B": SlotInit()}
    events = [
        FlashEvent("B", R(12, "d12")),
        TrialBootEvent("B", 1),
        HealthEvent("B", 12, 1),
        PowerLossEvent(),                # 标成功之后、确认落定之前断电
        TrialBootEvent("B", 2),          # B 已不可启动
        TrialBootEvent("A", 2),          # 回旧槽 A 普通重启
        HealthEvent("A", 11, 2),
        ConfirmEvent("A"),               # 旧槽重新确认，min_gen 维持 2
    ]
    auditor = SecureBootAuditor(
        AuditInput(images, events, initial_min_gen=2, slots=slots)
    ).run()
    print_trace(auditor, "确认窗口断电：从原输入判明可回旧槽，候选槽不可启动，代数不提高")
    assert auditor.recoveries[0].fell_back and auditor.recoveries[0].old_slot == "A"
    assert auditor.decisions[4].reason == RejectReason.SLOT_NOT_BOOTABLE.value
    assert auditor.state.min_gen == 2

    # 同一恢复也可以用“恢复切点”在重放中注入，结论等价
    print("\n  -- 切点注入等价性验证（事件2 健康证明后注入断电）--")
    cut_events = [e for e in events if not isinstance(e, PowerLossEvent)]
    auditor2 = SecureBootAuditor(
        AuditInput(images, cut_events, initial_min_gen=2, slots=slots)
    )
    rec = auditor2.inject_power_loss(after_index=2)
    auditor2.run()
    ok = rec.recoverable and rec.old_slot == "A" and not auditor2.state.slots["B"].bootable
    print(f"     切点恢复可回退={rec.recoverable} 旧槽={rec.old_slot} "
          f"B可启动={auditor2.state.slots['B'].bootable} → 与显式断电等价: {ok}")
    assert ok

    # 检查点：在确认点生成、验证，并演示篡改检出
    cp = auditor.checkpoint(after_index=7)
    valid, msg = auditor.verify_checkpoint(cp)
    print(f"\n  -- 检查点验证: {valid}（{msg}）")
    import copy
    bad = copy.deepcopy(cp)
    bad["state"]["min_gen"] = 99
    valid2, msg2 = auditor.verify_checkpoint(bad)
    print(f"     篡改检查点后: {valid2}（{msg2}）")
    assert valid and not valid2
    return auditor


def scenario_emergency_rollback_then_reboot() -> SecureBootAuditor:
    print("\n\n########## 场景 3：紧急回退后普通重启 ##########")
    images = [
        Image(FW, 11, "d11", 2, approved=True),
        Image(FW, 10, "d10", 1, approved=True),
    ]
    slots = {"A": SlotInit(R(11, "d11"), confirmed=True), "B": SlotInit()}
    events = [
        GrantExemptionEvent("E1", R(10, "d10"), expires_at=10),
        FlashEvent("B", R(10, "d10")),
        TrialBootEvent("B", 1),                 # gen1 < min_gen2，豁免放行并消费
        PowerLossEvent(),                       # 回旧槽 A
        TrialBootEvent("A", 2),                 # 普通重启，无需豁免
        HealthEvent("A", 11, 2),
        ConfirmEvent("A"),
        FlashEvent("B", R(10, "d10")),
        TrialBootEvent("B", 3),                 # 豁免已消费 → 拒绝
        RevokeExemptionEvent("E1"),             # 撤回一张已消费的豁免
        TrialBootEvent("B", 3),                 # 仍然拒绝（撤回优先报告）
    ]
    auditor = SecureBootAuditor(
        AuditInput(images, events, initial_min_gen=2, slots=slots)
    ).run()
    print_trace(auditor, "紧急豁免单次放行回滚镜像；消费后断电回旧槽，普通重启不碰豁免")
    assert auditor.state.exemptions["E1"].consumed
    assert auditor.decisions[8].reason == RejectReason.EXEMPTION_CONSUMED.value
    assert auditor.decisions[10].reason == RejectReason.EXEMPTION_REVOKED.value
    assert auditor.state.min_gen == 2
    return auditor


def main() -> None:
    scenario_same_digest_swap()
    scenario_confirmation_window_power_loss()
    scenario_emergency_rollback_then_reboot()
    print("\n\n全部演示场景断言通过。")


if __name__ == "__main__":
    main()
