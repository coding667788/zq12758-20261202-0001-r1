"""引擎与参考实现的逐步对拍。

每条轨迹限制为 2 镜像 / 6 事件；每处理一个事件，立即比较：

1. 本步裁决（接受/拒绝 + 拒绝原因编码）；
2. 归一化后的完整状态（持久 + 易失）。
"""
from __future__ import annotations

import sys
from pathlib import Path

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
    RevokeExemptionEvent,
    SlotInit,
    TrialBootEvent,
)
from secureboot_audit.engine import SecureBootAuditor  # noqa: E402
from secureboot_audit.reference import ReferenceAuditor  # noqa: E402

FW = "fw"
D10, D11, D12, DBAD = "d10", "d11", "d12", "d10-bad"


def ref(build: int, digest: str) -> ImageRef:
    return ImageRef(FW, build, digest)


def crosscheck(name: str, images: list[Image], events, min_gen: int = 0,
               slots: dict | None = None) -> None:
    bundle = AuditInput(
        images=images,
        events=events,
        initial_min_gen=min_gen,
        slots=slots or {"A": SlotInit(), "B": SlotInit()},
        max_images=2,
        max_events=6,
    )
    engine = SecureBootAuditor(bundle)
    ref_audit = ReferenceAuditor(bundle)

    for i in range(len(events)):
        engine.run_to(i)
        ref_audit.step(i)

        e_dec = engine.comparable_decisions()[-1]
        r_dec = ref_audit.comparable_decisions()[-1]
        assert e_dec == r_dec, (
            f"[{name}] 事件{i} 裁决不一致: 引擎={e_dec} 参考={r_dec}"
        )
        e_st, r_st = engine.comparable_state(), ref_audit.comparable_state()
        assert e_st == r_st, (
            f"[{name}] 事件{i} 状态不一致:\n引擎={e_st}\n参考={r_st}"
        )
    print(f"  对拍通过: {name}（{len(events)} 事件，逐步 {len(events)} 次比对）")


def main() -> None:
    print("== 2 镜像 / 6 事件参考实现逐步对拍 ==")

    # A. 正常路径：刷写→试启动→健康→确认→再刷写→试启动
    crosscheck(
        "A-正常确认与新试启动",
        [Image(FW, 10, D10, 1, True), Image(FW, 11, D11, 2, True)],
        [
            FlashEvent("A", ref(10, D10)),
            TrialBootEvent("A", 1),
            HealthEvent("A", 10, 1),
            ConfirmEvent("A"),
            FlashEvent("B", ref(11, D11)),
            TrialBootEvent("B", 2),
        ],
    )

    # B. 同号换摘要（未批准摘要）：验签拒绝，代数与尝试数不变
    crosscheck(
        "B-同号换摘要未批准",
        [Image(FW, 10, D10, 1, True), Image(FW, 10, DBAD, 1, False)],
        [
            FlashEvent("A", ref(10, D10)),
            TrialBootEvent("A", 1),
            HealthEvent("A", 10, 1),
            ConfirmEvent("A"),
            FlashEvent("A", ref(10, DBAD)),
            TrialBootEvent("A", 2),
        ],
    )

    # C. 同号换摘要（目录里根本没有该摘要）：DIGEST_MISMATCH
    crosscheck(
        "C-同号换摘要无法解析",
        [Image(FW, 10, D10, 1, True), Image(FW, 11, D11, 1, True)],
        [
            FlashEvent("A", ref(10, "d999")),
            TrialBootEvent("A", 1),
            FlashEvent("A", ref(10, D10)),
            TrialBootEvent("A", 1),
            HealthEvent("A", 10, 1),
            ConfirmEvent("A"),
        ],
    )

    # D. 紧急回退后普通重启：豁免单次消费，断电回旧槽，旧槽普通重启成功
    crosscheck(
        "D-紧急回退后普通重启",
        [Image(FW, 11, D11, 2, True), Image(FW, 10, D10, 1, True)],
        [
            GrantExemptionEvent("E1", ref(10, D10), None),
            FlashEvent("B", ref(10, D10)),
            TrialBootEvent("B", 1),
            PowerLossEvent(),
            TrialBootEvent("A", 2),
            HealthEvent("A", 11, 2),
        ],
        min_gen=2,
        slots={"A": SlotInit(ref(11, D11), confirmed=True), "B": SlotInit()},
    )

    # E. 豁免过期/撤回按事件顺序裁决
    crosscheck(
        "E-豁免过期与撤回",
        [Image(FW, 11, D11, 2, True), Image(FW, 10, D10, 1, True)],
        [
            GrantExemptionEvent("E1", ref(10, D10), expires_at=2),
            FlashEvent("B", ref(10, D10)),
            TrialBootEvent("B", 1),                      # tick3 > 2：过期
            GrantExemptionEvent("E2", ref(10, D10), None),
            RevokeExemptionEvent("E2"),
            TrialBootEvent("B", 1),                      # 撤回
        ],
        min_gen=2,
        slots={"A": SlotInit(ref(11, D11), confirmed=True), "B": SlotInit()},
    )

    # F. 豁免消费后不可复用；确认低代数镜像不降低 min_gen
    crosscheck(
        "F-豁免消费与代数只升不降",
        [Image(FW, 11, D11, 2, True), Image(FW, 10, D10, 1, True)],
        [
            GrantExemptionEvent("E1", ref(10, D10), None),
            FlashEvent("B", ref(10, D10)),
            TrialBootEvent("B", 1),                      # 消费 E1
            TrialBootEvent("B", 2),                      # 已消费：拒绝
            HealthEvent("B", 10, 1),                     # 仍绑定 seq1 候选
            ConfirmEvent("B"),                           # min_gen 维持 2
        ],
        min_gen=2,
        slots={"A": SlotInit(ref(11, D11), confirmed=True), "B": SlotInit()},
    )

    # G. 确认窗口断电：健康已成功、确认未落定，回旧槽，候选槽不可启动
    crosscheck(
        "G-确认窗口断电",
        [Image(FW, 11, D11, 2, True), Image(FW, 12, D12, 3, True)],
        [
            FlashEvent("B", ref(12, D12)),
            TrialBootEvent("B", 1),
            HealthEvent("B", 12, 1),
            PowerLossEvent(),
            TrialBootEvent("B", 2),                      # 不可启动
            TrialBootEvent("A", 2),                      # 回旧槽重启
        ],
        min_gen=2,
        slots={"A": SlotInit(ref(11, D11), confirmed=True), "B": SlotInit()},
    )

    print("全部逐步对拍通过。")


if __name__ == "__main__":
    main()
