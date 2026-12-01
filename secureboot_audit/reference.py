"""2 镜像 / 6 事件参考实现（独立于引擎的流程式对拍基线）。

设计上刻意与 :mod:`secureboot_audit.engine` 不同构：

* 全部状态是平铺变量/字典，没有 dataclass 状态对象；
* 事件分派用手写 if 链，不走通用 ``_process``；
* 镜像解析、豁免裁决、断电恢复各自内联展开。

语义必须与引擎严格一致，输出同样的拒绝原因编码。超出 2 镜像 / 6 事件
的输入直接报错——参考实现只承担小规模逐步对拍职责。
"""
from __future__ import annotations

from typing import Any, Optional

from .model import (
    AuditInput,
    ConfirmEvent,
    FlashEvent,
    GrantExemptionEvent,
    HealthEvent,
    ImageRef,
    PowerLossEvent,
    RejectReason,
    RevokeExemptionEvent,
    SLOT_A,
    SLOT_B,
    TrialBootEvent,
)

_REF_MAX_IMAGES = 2
_REF_MAX_EVENTS = 6


class ReferenceAuditor:
    def __init__(self, bundle: AuditInput):
        bundle.validate()
        if len(bundle.images) > _REF_MAX_IMAGES:
            raise ValueError(f"参考实现最多 {_REF_MAX_IMAGES} 镜像")
        if len(bundle.events) > _REF_MAX_EVENTS:
            raise ValueError(f"参考实现最多 {_REF_MAX_EVENTS} 事件")
        self.bundle = bundle

        # 镜像目录：image_id -> [{build, digest, gen, approved}]
        self.catalog: dict[str, list[dict[str, Any]]] = {}
        for img in bundle.images:
            self.catalog.setdefault(img.image_id, []).append(
                {
                    "build": img.build,
                    "digest": img.digest,
                    "gen": img.security_gen,
                    "approved": img.approved,
                }
            )

        # ---- 平铺持久状态
        self.min_gen = bundle.initial_min_gen
        self.attempts = 0
        self.last_confirmed: Optional[tuple] = None
        self.bricked = False
        self.s_ref: dict[str, Optional[tuple]] = {
            SLOT_A: None, SLOT_B: None,
        }
        self.s_conf: dict[str, bool] = {SLOT_A: False, SLOT_B: False}
        self.s_boot: dict[str, bool] = {SLOT_A: True, SLOT_B: True}
        # 槽初始内容（含已确认镜像）
        for _slot, _init in bundle.slots.items():
            if _init.ref is not None:
                self.s_ref[_slot] = _init.ref.as_tuple()
                self.s_conf[_slot] = _init.confirmed
        # 当前运行槽（持久）：唯一合法的断电恢复目标
        _confirmed = [s for s in (SLOT_A, SLOT_B) if self.s_conf[s]]
        self.active: Optional[str] = _confirmed[0] if _confirmed else None
        # ---- 易失
        self.s_mark: dict[str, bool] = {SLOT_A: False, SLOT_B: False}
        self.cand: Optional[dict[str, Any]] = None
        # 豁免 id -> (ref_tuple, expires, granted_at, revoked, consumed)
        self.exempt: dict[str, list] = {}

        self.decisions: list[tuple[bool, Optional[str]]] = []
        self.trace: list[dict[str, Any]] = []  # 每步快照，供逐步对拍

    # ------------------------------------------------------------ 内联工具
    def _lookup(self, ref: ImageRef) -> tuple[Optional[dict], Optional[str]]:
        rows = self.catalog.get(ref.image_id)
        if not rows:
            return None, RejectReason.UNKNOWN_IMAGE.value
        for row in rows:
            if row["build"] == ref.build and row["digest"] == ref.digest:
                return row, None
        if any(row["build"] == ref.build for row in rows):
            return None, RejectReason.DIGEST_MISMATCH.value
        return None, RejectReason.UNKNOWN_IMAGE.value

    def _exempt_pick(self, ref_tuple: tuple, tick: int) -> tuple[Optional[str], Optional[str]]:
        found = [k for k, v in self.exempt.items() if v[0] == ref_tuple]
        if not found:
            return None, RejectReason.NO_MATCHING_EXEMPTION.value
        # 任一可用即放行（取最早授予）；全部不可用才拒绝，原因 撤回 > 过期 > 已消费
        usable = [
            k for k in found
            if not self.exempt[k][3]
            and not self.exempt[k][4]
            and (self.exempt[k][1] is None or tick <= self.exempt[k][1])
        ]
        if usable:
            return min(usable, key=lambda k: self.exempt[k][2]), None
        if any(self.exempt[k][3] for k in found):
            return None, RejectReason.EXEMPTION_REVOKED.value
        if any(self.exempt[k][1] is not None and tick > self.exempt[k][1] for k in found):
            return None, RejectReason.EXEMPTION_EXPIRED.value
        return None, RejectReason.EXEMPTION_CONSUMED.value

    def _decide(self, ok: bool, reason: Optional[str]) -> None:
        self.decisions.append((ok, reason))

    # ------------------------------------------------------------ 逐步重放
    def step(self, idx: int) -> None:
        ev = self.bundle.events[idx]
        tick = ev.tick

        if self.bricked:
            self._decide(False, RejectReason.NO_CONFIRMED_SLOT.value)
            self._snapshot(idx)
            return

        if isinstance(ev, FlashEvent):
            row, err = self._lookup(ev.ref)
            if err:
                self._decide(False, err)
            else:
                if self.cand and self.cand["slot"] == ev.slot:
                    self.cand = None
                self.s_ref[ev.slot] = ev.ref.as_tuple()
                self.s_conf[ev.slot] = False
                self.s_boot[ev.slot] = True
                self.s_mark[ev.slot] = False
                self._decide(True, None)

        elif isinstance(ev, TrialBootEvent):
            ref_tuple = self.s_ref[ev.slot]
            if ref_tuple is None:
                self._decide(False, RejectReason.SLOT_EMPTY.value)
            else:
                row, err = self._lookup(ImageRef(*ref_tuple))
                if err:
                    self._decide(False, err)
                elif not self.s_boot[ev.slot]:
                    self._decide(False, RejectReason.SLOT_NOT_BOOTABLE.value)
                elif ev.seq != self.attempts + 1:
                    self._decide(False, RejectReason.TRIAL_SEQ_MISMATCH.value)
                elif not row["approved"]:
                    self._decide(False, RejectReason.SIGNATURE_NOT_APPROVED.value)
                else:
                    use_id: Optional[str] = None
                    if row["gen"] < self.min_gen:
                        use_id, err = self._exempt_pick(ref_tuple, tick)
                        if err:
                            self._decide(False, err)
                            self._snapshot(idx)
                            return
                    self.attempts += 1
                    self.cand = {
                        "slot": ev.slot, "build": row["build"], "seq": ev.seq,
                        "marked": False, "exempt": use_id,
                    }
                    self.s_mark = {SLOT_A: False, SLOT_B: False}
                    if use_id:
                        self.exempt[use_id][4] = True   # 消费持久记账
                    self._decide(True, None)

        elif isinstance(ev, HealthEvent):
            if self.cand is None:
                self._decide(False, RejectReason.NO_ACTIVE_TRIAL.value)
            elif ev.slot != self.cand["slot"]:
                self._decide(False, RejectReason.HEALTH_SLOT_MISMATCH.value)
            elif ev.build != self.cand["build"]:
                self._decide(False, RejectReason.HEALTH_BUILD_MISMATCH.value)
            elif ev.seq != self.cand["seq"]:
                self._decide(False, RejectReason.HEALTH_SEQ_MISMATCH.value)
            else:
                self.cand["marked"] = True
                self.s_mark[self.cand["slot"]] = True
                self._decide(True, None)

        elif isinstance(ev, ConfirmEvent):
            if self.cand is None or not self.cand["marked"]:
                self._decide(False, RejectReason.NO_PENDING_CONFIRMATION.value)
            elif ev.slot != self.cand["slot"]:
                self._decide(False, RejectReason.CONFIRM_SLOT_MISMATCH.value)
            else:
                slot = self.cand["slot"]
                ref_tuple = self.s_ref[slot]
                row, err = self._lookup(ImageRef(*ref_tuple))
                if err:
                    self._decide(False, err)
                else:
                    self.s_conf[slot] = True
                    self.s_mark[slot] = False
                    self.s_boot[slot] = True
                    self.active = slot
                    self.last_confirmed = ref_tuple
                    if row["gen"] > self.min_gen:
                        self.min_gen = row["gen"]
                    self.cand = None
                    self._decide(True, None)

        elif isinstance(ev, GrantExemptionEvent):
            if ev.exemption_id in self.exempt:
                self._decide(False, RejectReason.EXEMPTION_DUPLICATE.value)
            else:
                _, err = self._lookup(ev.ref)
                if err:
                    self._decide(False, err)
                else:
                    self.exempt[ev.exemption_id] = [
                        ev.ref.as_tuple(), ev.expires_at, tick, False, False,
                    ]
                    self._decide(True, None)

        elif isinstance(ev, RevokeExemptionEvent):
            if ev.exemption_id not in self.exempt:
                self._decide(False, RejectReason.UNKNOWN_EXEMPTION.value)
            else:
                self.exempt[ev.exemption_id][3] = True
                self._decide(True, None)

        elif isinstance(ev, PowerLossEvent):
            self._power_loss()
            self._decide(True, None)
        else:
            self._decide(False, RejectReason.INVALID_INPUT.value)

        self._snapshot(idx)

    def _power_loss(self) -> None:
        if self.cand is None:
            self.s_mark = {SLOT_A: False, SLOT_B: False}
            return
        cand_slot = self.cand["slot"]

        # 无已确认运行槽（active 为 None 表示从未确认过任何槽）
        if self.active is None:
            self.bricked = True
            self.cand = None
            return
        # 刷写覆盖了运行槽本身：旧镜像已不存在，无槽可回
        # （放在 confirmed 检查之前：刷写会清掉该槽的 confirmed 标记）
        if cand_slot == self.active:
            self.bricked = True
            self.cand = None
            return
        if not self.s_conf[self.active]:
            self.bricked = True
            self.cand = None
            return

        old_tuple = self.s_ref[self.active]
        row, err = self._lookup(ImageRef(*old_tuple))
        if err or row["gen"] < self.min_gen:
            self.bricked = True
            self.cand = None
            return
        # 回当前运行槽：候选槽不可启动
        self.s_boot[cand_slot] = False
        self.s_mark[cand_slot] = False
        self.s_conf[cand_slot] = False
        self.s_mark[self.active] = False
        self.cand = None

    def _snapshot(self, idx: int) -> None:
        self.trace.append({"index": idx, "state": self.comparable_state(),
                           "decision": self.decisions[-1]})

    def run(self) -> "ReferenceAuditor":
        for idx in range(len(self.bundle.events)):
            self.step(idx)
        return self

    # ------------------------------------------------------------ 对拍接口
    def comparable_state(self) -> dict[str, Any]:
        cand_out = None
        if self.cand is not None:
            cand_out = (
                self.cand["slot"], self.cand["build"], self.cand["seq"],
                self.cand["marked"], self.cand["exempt"],
            )
        return {
            "min_gen": self.min_gen,
            "boot_attempts": self.attempts,
            "last_confirmed": self.last_confirmed,
            "active_slot": self.active,
            "candidate": cand_out,
            "slots": {
                s: (self.s_ref[s], self.s_conf[s], self.s_boot[s], self.s_mark[s])
                for s in (SLOT_A, SLOT_B)
            },
            "exemptions": {
                k: (v[0], v[1], v[3], v[4]) for k, v in sorted(self.exempt.items())
            },
            "bricked": self.bricked,
        }

    def comparable_decisions(self) -> list[tuple[bool, Optional[str]]]:
        return list(self.decisions)
