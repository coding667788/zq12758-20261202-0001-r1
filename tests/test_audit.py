"""引擎场景测试（unittest）。

覆盖重点：
* 同号换摘要（未批准 / 目录无此摘要两条路径）；
* 确认窗口断电（显式事件 + 恢复切点两种注入方式）；
* 紧急回退后普通重启（豁免消费、断电回旧槽、旧槽重启成功）；
* 健康证明的槽/构建号/启动序号三要素绑定；
* 豁免过期、撤回、消费的事件顺序裁决；
* 不可恢复（砖化）的两种来源；
* 检查点指纹与重放验证、篡改检出；
* 6 镜像 / 18 事件 / 4 切点的规模上限。
"""
from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from secureboot_audit.model import (  # noqa: E402
    MAX_EVENTS,
    MAX_IMAGES,
    MAX_RECOVERY_CUTPOINTS,
    AuditInput,
    ConfirmEvent,
    FlashEvent,
    GrantExemptionEvent,
    HealthEvent,
    Image,
    ImageRef,
    PowerLossEvent,
    RevokeExemptionEvent,
    RejectReason,
    SlotInit,
    TrialBootEvent,
)
from secureboot_audit.engine import SecureBootAuditor  # noqa: E402

FW = "fw"


def R(build: int, digest: str) -> ImageRef:
    return ImageRef(FW, build, digest)


def reasons(auditor: SecureBootAuditor) -> list[str | None]:
    return [d.reason for d in auditor.decisions]


class SameDigestSwapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.images = [
            Image(FW, 10, "d10", 1, True),
            Image(FW, 10, "d10-bad", 1, False),  # 同号换摘要，未批准
            Image(FW, 10, "d10-ghost", 1, True),  # 不会被任何引用使用
        ]

    def test_unapproved_digest_rejected(self) -> None:
        events = [
            FlashEvent("A", R(10, "d10")),
            TrialBootEvent("A", 1),
            HealthEvent("A", 10, 1),
            ConfirmEvent("A"),
            FlashEvent("A", R(10, "d10-bad")),
            TrialBootEvent("A", 2),
        ]
        auditor = SecureBootAuditor(AuditInput(self.images, events)).run()
        self.assertTrue(auditor.decisions[3].accepted)
        self.assertFalse(auditor.decisions[5].accepted)
        self.assertEqual(
            auditor.decisions[5].reason,
            RejectReason.SIGNATURE_NOT_APPROVED.value,
        )
        # 拒绝后代数与尝试数均不变
        self.assertEqual(auditor.state.boot_attempts, 1)
        self.assertEqual(auditor.state.min_gen, 1)
        # 最后确认镜像仍是旧摘要
        self.assertEqual(auditor.state.last_confirmed, R(10, "d10"))

    def test_unknown_digest_is_mismatch(self) -> None:
        events = [FlashEvent("B", R(10, "d999"))]
        auditor = SecureBootAuditor(AuditInput(self.images, events)).run()
        self.assertFalse(auditor.decisions[0].accepted)
        self.assertEqual(auditor.decisions[0].reason,
                         RejectReason.DIGEST_MISMATCH.value)

    def test_unknown_build(self) -> None:
        events = [FlashEvent("B", R(77, "d77"))]
        auditor = SecureBootAuditor(AuditInput(self.images, events)).run()
        self.assertEqual(auditor.decisions[0].reason,
                         RejectReason.UNKNOWN_IMAGE.value)


class ConfirmationWindowPowerLossTests(unittest.TestCase):
    def setUp(self) -> None:
        self.images = [
            Image(FW, 11, "d11", 2, True),
            Image(FW, 12, "d12", 3, True),
        ]
        self.slots = {
            "A": SlotInit(R(11, "d11"), confirmed=True),
            "B": SlotInit(),
        }

    def _build(self) -> AuditInput:
        return AuditInput(
            self.images,
            [
                FlashEvent("B", R(12, "d12")),
                TrialBootEvent("B", 1),
                HealthEvent("B", 12, 1),
                PowerLossEvent(),
                TrialBootEvent("B", 2),
                TrialBootEvent("A", 2),
            ],
            initial_min_gen=2,
            slots=self.slots,
        )

    def test_explicit_power_loss_event(self) -> None:
        auditor = SecureBootAuditor(self._build()).run()
        rec = auditor.recoveries[0]
        self.assertTrue(rec.recoverable)
        self.assertTrue(rec.fell_back)
        self.assertEqual(rec.old_slot, "A")
        self.assertEqual(rec.candidate_slot, "B")
        # 候选槽不可启动：再试启动 B 被拒
        self.assertEqual(auditor.decisions[4].reason,
                         RejectReason.SLOT_NOT_BOOTABLE.value)
        # 回到旧槽 A 普通重启成功
        self.assertTrue(auditor.decisions[5].accepted)
        # 确认未落定：min_gen 不能提高，尝试数只计成功试启动
        self.assertEqual(auditor.state.min_gen, 2)
        self.assertEqual(auditor.state.boot_attempts, 2)
        # 回到旧槽 A 的试启动成为当前候选
        self.assertEqual(auditor.state.candidate.slot, "A")
        self.assertEqual(auditor.state.candidate.build, 11)

    def test_recovery_cutpoint_equivalent(self) -> None:
        # 切点注入：事件2（健康证明）之后断电，与显式断电事件等价
        bundle = self._build()
        bundle.events = [e for e in bundle.events if not isinstance(e, PowerLossEvent)]
        auditor = SecureBootAuditor(bundle)
        rec = auditor.inject_power_loss(after_index=2)
        auditor.run()
        self.assertTrue(rec.recoverable)
        self.assertEqual(rec.cutpoint, 2)
        self.assertEqual(rec.old_slot, "A")
        self.assertFalse(auditor.state.slots["B"].bootable)
        self.assertEqual(auditor.decisions[3].reason,
                         RejectReason.SLOT_NOT_BOOTABLE.value)
        self.assertTrue(auditor.decisions[4].accepted)

    def test_power_loss_before_health_falls_back_to_active_slot(self) -> None:
        # 试启动中途断电（健康证明之前）：未确认候选仍不能成为恢复目标，
        # 回当前运行槽 A；候选槽 B 同样被标记不可启动
        bundle = AuditInput(
            self.images,
            [
                FlashEvent("B", R(12, "d12")),
                TrialBootEvent("B", 1),
                PowerLossEvent(),
                TrialBootEvent("B", 2),
                TrialBootEvent("A", 2),
            ],
            initial_min_gen=2,
            slots=copy.deepcopy(self.slots),
        )
        auditor = SecureBootAuditor(bundle).run()
        rec = auditor.recoveries[0]
        self.assertTrue(rec.recoverable)
        self.assertTrue(rec.fell_back)
        self.assertEqual(rec.old_slot, "A")
        self.assertFalse(auditor.state.slots["B"].bootable)
        self.assertEqual(auditor.decisions[3].reason,
                         RejectReason.SLOT_NOT_BOOTABLE.value)
        self.assertTrue(auditor.decisions[4].accepted)


class EmergencyRollbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.images = [
            Image(FW, 11, "d11", 2, True),
            Image(FW, 10, "d10", 1, True),
        ]
        self.slots = {
            "A": SlotInit(R(11, "d11"), confirmed=True),
            "B": SlotInit(),
        }

    def test_exemption_then_normal_reboot(self) -> None:
        bundle = AuditInput(
            self.images,
            [
                GrantExemptionEvent("E1", R(10, "d10"), None),
                FlashEvent("B", R(10, "d10")),
                TrialBootEvent("B", 1),
                PowerLossEvent(),
                TrialBootEvent("A", 2),
                HealthEvent("A", 11, 2),
            ],
            initial_min_gen=2,
            slots=copy.deepcopy(self.slots),
        )
        auditor = SecureBootAuditor(bundle).run()
        # 豁免被试启动消费且持久记账
        self.assertTrue(auditor.state.exemptions["E1"].consumed)
        # 普通重启 A 成功（未再使用豁免）
        self.assertTrue(auditor.decisions[4].accepted)
        self.assertTrue(auditor.decisions[5].accepted)
        self.assertIsNone(auditor.state.candidate.exempt_id
                          if auditor.state.candidate else None)

    def test_consumed_exemption_cannot_reuse_after_reboot(self) -> None:
        bundle = AuditInput(
            self.images,
            [
                GrantExemptionEvent("E1", R(10, "d10"), None),
                FlashEvent("B", R(10, "d10")),
                TrialBootEvent("B", 1),
                PowerLossEvent(),
                FlashEvent("B", R(10, "d10")),
                TrialBootEvent("B", 2),
            ],
            initial_min_gen=2,
            slots=copy.deepcopy(self.slots),
        )
        auditor = SecureBootAuditor(bundle).run()
        self.assertEqual(auditor.decisions[5].reason,
                         RejectReason.EXEMPTION_CONSUMED.value)

    def test_expired_revoked_ordering(self) -> None:
        bundle = AuditInput(
            self.images,
            [
                GrantExemptionEvent("E1", R(10, "d10"), expires_at=2),
                GrantExemptionEvent("E2", R(10, "d10"), None),
                FlashEvent("B", R(10, "d10")),
                TrialBootEvent("B", 1),                      # tick4：E1 过期、E2 可用 → 用 E2
                RevokeExemptionEvent("E2"),
                TrialBootEvent("B", 2),                      # E1 过期且 E2 撤回 → 撤回优先
            ],
            initial_min_gen=2,
            slots=copy.deepcopy(self.slots),
        )
        auditor = SecureBootAuditor(bundle).run()
        self.assertTrue(auditor.decisions[3].accepted)
        self.assertEqual(auditor.state.exemptions["E1"].consumed, False)
        self.assertEqual(auditor.state.exemptions["E2"].consumed, True)
        self.assertEqual(auditor.decisions[5].reason,
                         RejectReason.EXEMPTION_REVOKED.value)

    def test_revoked_takes_priority_over_expired(self) -> None:
        bundle = AuditInput(
            self.images,
            [
                GrantExemptionEvent("E1", R(10, "d10"), expires_at=1),
                RevokeExemptionEvent("E1"),
                FlashEvent("B", R(10, "d10")),
                TrialBootEvent("B", 1),
            ],
            initial_min_gen=2,
            slots=copy.deepcopy(self.slots),
        )
        auditor = SecureBootAuditor(bundle).run()
        self.assertEqual(auditor.decisions[3].reason,
                         RejectReason.EXEMPTION_REVOKED.value)

    def test_confirm_low_gen_never_lowers_boundary(self) -> None:
        bundle = AuditInput(
            self.images,
            [
                GrantExemptionEvent("E1", R(10, "d10"), None),
                FlashEvent("B", R(10, "d10")),
                TrialBootEvent("B", 1),
                HealthEvent("B", 10, 1),
                ConfirmEvent("B"),
            ],
            initial_min_gen=2,
            slots=copy.deepcopy(self.slots),
        )
        auditor = SecureBootAuditor(bundle).run()
        self.assertTrue(auditor.decisions[4].accepted)
        self.assertEqual(auditor.state.min_gen, 2)       # 只升不降
        self.assertEqual(auditor.state.last_confirmed, R(10, "d10"))

    def test_exemption_for_unapproved_image_still_rejected(self) -> None:
        images = self.images + [Image(FW, 9, "d9", 1, False)]
        bundle = AuditInput(
            images,
            [
                GrantExemptionEvent("E1", R(9, "d9"), None),
                FlashEvent("B", R(9, "d9")),
                TrialBootEvent("B", 1),
            ],
            initial_min_gen=2,
            slots=copy.deepcopy(self.slots),
        )
        auditor = SecureBootAuditor(bundle).run()
        self.assertEqual(auditor.decisions[2].reason,
                         RejectReason.SIGNATURE_NOT_APPROVED.value)

    def test_rollback_without_exemption_rejected(self) -> None:
        bundle = AuditInput(
            self.images,
            [FlashEvent("B", R(10, "d10")), TrialBootEvent("B", 1)],
            initial_min_gen=2,
            slots=copy.deepcopy(self.slots),
        )
        auditor = SecureBootAuditor(bundle).run()
        self.assertFalse(auditor.decisions[1].accepted)
        self.assertEqual(auditor.decisions[1].reason,
                         RejectReason.NO_MATCHING_EXEMPTION.value)
        self.assertEqual(auditor.state.boot_attempts, 0)


class HealthBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.images = [Image(FW, 10, "d10", 1, True),
                       Image(FW, 11, "d11", 1, True)]
        self.slots = {"A": SlotInit(R(10, "d10"), True), "B": SlotInit()}

    def test_all_three_bindings(self) -> None:
        base = [
            FlashEvent("B", R(11, "d11")),
            TrialBootEvent("B", 1),
        ]
        # 槽不符
        a = SecureBootAuditor(AuditInput(
            self.images, base + [HealthEvent("A", 11, 1)],
            slots=copy.deepcopy(self.slots))).run()
        self.assertEqual(a.decisions[2].reason,
                         RejectReason.HEALTH_SLOT_MISMATCH.value)
        # 构建号不符
        b = SecureBootAuditor(AuditInput(
            self.images, base + [HealthEvent("B", 10, 1)],
            slots=copy.deepcopy(self.slots))).run()
        self.assertEqual(b.decisions[2].reason,
                         RejectReason.HEALTH_BUILD_MISMATCH.value)
        # 启动序号不符
        c = SecureBootAuditor(AuditInput(
            self.images, base + [HealthEvent("B", 11, 9)],
            slots=copy.deepcopy(self.slots))).run()
        self.assertEqual(c.decisions[2].reason,
                         RejectReason.HEALTH_SEQ_MISMATCH.value)
        # 无在途试启动
        d = SecureBootAuditor(AuditInput(
            self.images, [HealthEvent("A", 10, 1)],
            slots=copy.deepcopy(self.slots))).run()
        self.assertEqual(d.decisions[0].reason,
                         RejectReason.NO_ACTIVE_TRIAL.value)

    def test_confirm_requires_pending_success(self) -> None:
        bundle = AuditInput(
            self.images,
            [FlashEvent("B", R(11, "d11")), TrialBootEvent("B", 1),
             ConfirmEvent("B")],
            slots=copy.deepcopy(self.slots),
        )
        auditor = SecureBootAuditor(bundle).run()
        self.assertEqual(auditor.decisions[2].reason,
                         RejectReason.NO_PENDING_CONFIRMATION.value)


class BrickTests(unittest.TestCase):
    def setUp(self) -> None:
        self.images = [
            Image(FW, 11, "d11", 2, True),
            Image(FW, 12, "d12", 3, True),
        ]

    def test_no_confirmed_active_slot_bricks(self) -> None:
        # 没有任何已确认运行槽：试启动 B 后断电，无槽可回
        bundle = AuditInput(
            self.images,
            [FlashEvent("B", R(12, "d12")), TrialBootEvent("B", 1),
             HealthEvent("B", 12, 1), PowerLossEvent(),
             TrialBootEvent("A", 2)],
            initial_min_gen=2,
            slots={"A": SlotInit(R(11, "d11"), confirmed=False), "B": SlotInit()},
        )
        auditor = SecureBootAuditor(bundle).run()
        self.assertFalse(auditor.recoveries[0].recoverable)
        self.assertEqual(auditor.recoveries[0].reason,
                         RejectReason.NO_CONFIRMED_SLOT.value)
        self.assertTrue(auditor.state.bricked)
        # 砖化后一切事件被拒
        self.assertEqual(auditor.decisions[4].reason,
                         RejectReason.NO_CONFIRMED_SLOT.value)

    def test_active_slot_overwritten_by_flash_bricks(self) -> None:
        # 刷写覆盖了当前运行槽 A 本身并试启动：旧镜像已不存在，断电即砖化
        bundle = AuditInput(
            self.images,
            [FlashEvent("A", R(12, "d12")), TrialBootEvent("A", 1),
             HealthEvent("A", 12, 1), PowerLossEvent()],
            initial_min_gen=2,
            slots={"A": SlotInit(R(11, "d11"), confirmed=True), "B": SlotInit()},
        )
        auditor = SecureBootAuditor(bundle).run()
        self.assertFalse(auditor.recoveries[0].recoverable)
        self.assertEqual(auditor.recoveries[0].reason,
                         RejectReason.OLD_SLOT_NOT_CONFIRMED.value)
        self.assertTrue(auditor.state.bricked)

    def test_old_slot_below_min_gen_bricks(self) -> None:
        # 旧槽虽确认，但其代数低于持久边界（边界曾被更高版本确认抬高）
        bundle = AuditInput(
            self.images,
            [FlashEvent("B", R(12, "d12")), TrialBootEvent("B", 1),
             HealthEvent("B", 12, 1), PowerLossEvent()],
            initial_min_gen=3,
            slots={"A": SlotInit(R(11, "d11"), confirmed=True), "B": SlotInit()},
        )
        auditor = SecureBootAuditor(bundle).run()
        self.assertFalse(auditor.recoveries[0].recoverable)
        self.assertEqual(auditor.recoveries[0].reason,
                         RejectReason.OLD_SLOT_BELOW_MIN_GEN.value)
        self.assertTrue(auditor.state.bricked)


class CheckpointTests(unittest.TestCase):
    def test_verify_roundtrip_and_tamper(self) -> None:
        images = [Image(FW, 10, "d10", 1, True), Image(FW, 11, "d11", 2, True)]
        events = [
            FlashEvent("A", R(10, "d10")),
            TrialBootEvent("A", 1),
            HealthEvent("A", 10, 1),
            ConfirmEvent("A"),
        ]
        auditor = SecureBootAuditor(AuditInput(images, events)).run()
        cp = auditor.checkpoint(after_index=3)

        ok, msg = auditor.verify_checkpoint(cp)
        self.assertTrue(ok, msg)

        # 篡改持久代数：指纹失配
        tampered = copy.deepcopy(cp)
        tampered["state"]["min_gen"] = 99
        ok, msg = auditor.verify_checkpoint(tampered)
        self.assertFalse(ok)
        self.assertIn("指纹", msg)

        # 指纹修复但内容伪造：与原输入重放对拍不一致
        tampered2 = copy.deepcopy(cp)
        tampered2["state"]["min_gen"] = 99
        tampered2["fingerprint"] = SecureBootAuditor._fingerprint(
            {k: v for k, v in tampered2.items() if k != "fingerprint"})
        ok, msg = auditor.verify_checkpoint(tampered2)
        self.assertFalse(ok)
        self.assertIn("重放", msg)

    def test_verify_against_fresh_replay(self) -> None:
        images = [Image(FW, 10, "d10", 1, True)]
        events = [FlashEvent("A", R(10, "d10")), TrialBootEvent("A", 1)]
        auditor = SecureBootAuditor(AuditInput(images, events)).run()
        cp = auditor.checkpoint(after_index=1)
        # 用全新审计器从原输入验证同一检查点
        fresh = SecureBootAuditor(AuditInput(images, events))
        ok, _ = fresh.verify_checkpoint(cp)
        self.assertTrue(ok)


class LimitTests(unittest.TestCase):
    def test_six_images_eighteen_events(self) -> None:
        images = [Image(FW, b, f"d{b}", b, True) for b in range(1, 7)]
        self.assertEqual(len(images), MAX_IMAGES)
        events = [
            GrantExemptionEvent("E1", R(1, "d1"), None),
            RevokeExemptionEvent("E1"),
            FlashEvent("A", R(1, "d1")),
            TrialBootEvent("A", 1),
            HealthEvent("A", 1, 1),
            ConfirmEvent("A"),
            FlashEvent("B", R(2, "d2")),
            TrialBootEvent("B", 2),
            HealthEvent("B", 2, 2),
            ConfirmEvent("B"),
            FlashEvent("A", R(3, "d3")),
            TrialBootEvent("A", 3),
            PowerLossEvent(),
            FlashEvent("A", R(4, "d4")),
            TrialBootEvent("A", 4),
            HealthEvent("A", 4, 4),
            ConfirmEvent("A"),
            TrialBootEvent("A", 5),
        ]
        self.assertEqual(len(events), MAX_EVENTS)
        auditor = SecureBootAuditor(AuditInput(images, events)).run()
        self.assertEqual(len(auditor.decisions), MAX_EVENTS)
        self.assertEqual(auditor.state.min_gen, 4)
        self.assertEqual(auditor.state.boot_attempts, 5)

    def test_over_limit_rejected(self) -> None:
        images = [Image(FW, b, f"d{b}", 1, True) for b in range(1, 7)]
        with self.assertRaises(ValueError):
            AuditInput(images + [Image("other", 1, "x", 1, True)], []).validate()
        events = [FlashEvent("A", R(1, "d1")) for _ in range(MAX_EVENTS + 1)]
        with self.assertRaises(ValueError):
            AuditInput(images, events).validate()

    def test_four_cutpoint_cap(self) -> None:
        images = [Image(FW, 10, "d10", 1, True), Image(FW, 11, "d11", 1, True)]
        # 6 个事件，逐事件注入切点；容量测试只验证切点记账，不重放后续事件
        events = [FlashEvent("A", R(10, "d10"))] + [
            TrialBootEvent("A", 1) for _ in range(5)
        ]
        auditor = SecureBootAuditor(AuditInput(images, events, max_events=6))
        for i in range(MAX_RECOVERY_CUTPOINTS):
            auditor.inject_power_loss(after_index=i)
        self.assertEqual(len(auditor.recoveries), MAX_RECOVERY_CUTPOINTS)
        with self.assertRaises(RuntimeError):
            auditor.inject_power_loss(after_index=4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
