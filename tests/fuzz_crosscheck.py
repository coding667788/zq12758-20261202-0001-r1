"""随机差分对拍：自动生成 2 镜像 / 6 事件轨迹，逐步比对引擎与参考实现。

固定随机种子，可复现。生成空间刻意收窄到参考实现支持的规模，
但事件组合随机，覆盖手工轨迹想不到的排列。
"""
from __future__ import annotations

import random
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
BUILDS = [10, 11]
DIGESTS = {10: "d10", 11: "d11"}
SLOTS = ("A", "B")
N_TRACES = 300
SEED = 20261202


def make_images(rng: random.Random) -> list[Image]:
    # 两个 build；批准与否随机，保证“未批准摘要”分支也被走到
    return [
        Image(FW, 10, DIGESTS[10], 1, rng.random() > 0.25),
        Image(FW, 11, DIGESTS[11], 2, rng.random() > 0.25),
    ]


def make_events(rng: random.Random) -> list:
    events = []
    used_exemptions: set[str] = set()
    for _ in range(6):
        slot = rng.choice(SLOTS)
        build = rng.choice(BUILDS)
        digest = DIGESTS[build]
        # 1/8 概率换成不存在的摘要，制造 DIGEST_MISMATCH
        if rng.random() < 0.125:
            digest = "ghost"
        seq = rng.randint(1, 4)
        kind = rng.choice(
            ["flash", "trial", "health", "confirm", "grant", "revoke", "power"]
        )

        if kind == "flash":
            events.append(FlashEvent(slot, ImageRef(FW, build, digest)))
        elif kind == "trial":
            events.append(TrialBootEvent(slot, seq))
        elif kind == "health":
            events.append(HealthEvent(slot, build, seq))
        elif kind == "confirm":
            events.append(ConfirmEvent(slot))
        elif kind == "grant":
            eid = f"E{rng.randint(1, 3)}"
            if eid not in used_exemptions:
                used_exemptions.add(eid)
                expires = rng.choice([None, 1, 3, 6])
                events.append(
                    GrantExemptionEvent(eid, ImageRef(FW, build, digest), expires)
                )
            else:
                events.append(FlashEvent(slot, ImageRef(FW, build, digest)))
        elif kind == "revoke":
            if used_exemptions:
                events.append(RevokeExemptionEvent(rng.choice(sorted(used_exemptions))))
            else:
                events.append(PowerLossEvent())
        else:
            events.append(PowerLossEvent())
    return events


def main() -> None:
    rng = random.Random(SEED)
    mismatches = 0
    for n in range(N_TRACES):
        images = make_images(rng)
        events = make_events(rng)
        min_gen = rng.choice([0, 1, 2])
        # 初始槽内容也随机（含已确认镜像）
        slots = {}
        for slot in SLOTS:
            if rng.random() < 0.6:
                b = rng.choice(BUILDS)
                slots[slot] = SlotInit(ImageRef(FW, b, DIGESTS[b]),
                                       confirmed=rng.random() < 0.7)
            else:
                slots[slot] = SlotInit()

        bundle = AuditInput(images, events, initial_min_gen=min_gen,
                            slots=slots, max_images=2, max_events=6)
        engine = SecureBootAuditor(bundle)
        ref_audit = ReferenceAuditor(bundle)

        for i in range(len(events)):
            engine.run_to(i)
            ref_audit.step(i)
            if engine.comparable_decisions()[-1] != ref_audit.comparable_decisions()[-1]:
                mismatches += 1
                print(f"轨迹{n} 事件{i} 裁决不一致:\n{events}\n"
                      f"引擎={engine.comparable_decisions()[-1]} "
                      f"参考={ref_audit.comparable_decisions()[-1]}")
                break
            if engine.comparable_state() != ref_audit.comparable_state():
                mismatches += 1
                print(f"轨迹{n} 事件{i} 状态不一致:\n{events}\n"
                      f"引擎={engine.comparable_state()}\n参考={ref_audit.comparable_state()}")
                break

    if mismatches:
        print(f"差分对拍发现 {mismatches} 处不一致")
        sys.exit(1)
    print(f"随机差分对拍通过：{N_TRACES} 条轨迹 × 6 步 = {N_TRACES * 6} 次逐步比对，零分歧")


if __name__ == "__main__":
    main()
