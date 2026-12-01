"""离线安全启动审计器 —— 核心引擎。

状态分层
========
* 持久状态（断电不丢）：启动尝试数 ``boot_attempts``、每槽确认状态与可启动标记、
  最后确认镜像 ``last_confirmed``、最低安全代数 ``min_gen``、豁免的授予/撤回/消费记录；
* 易失状态（断电即失）：当前试启动候选 ``candidate``、槽的“已标成功未确认”标记
  ``marked_success``。

关键不变量
==========
1. 试启动只能选择验签结论为批准的摘要；同号换摘要在解析阶段被识别
   （``DIGEST_MISMATCH``），未批准摘要被拒绝（``SIGNATURE_NOT_APPROVED``）。
2. 镜像安全代数低于持久最低代数时构成回滚，只有一张“按事件顺序仍有效”的
   紧急豁免能放行单次启动；豁免被消费即持久记账，断电后也不能再用。
3. 最低安全代数只能在确认记录落定后提高（且只升不降）；紧急豁免永不降低它。
4. 断电若发生在“候选标成功 → 确认落定”的窗口内，恢复只依据原输入裁决：
   旧槽已确认且其代数不低于持久最低代数，才能回旧槽，候选槽标记不可启动；
   否则设备进入不可恢复（砖化）状态。
"""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Optional

from .model import (
    MAX_RECOVERY_CUTPOINTS,
    ConfirmEvent,
    Event,
    FlashEvent,
    GrantExemptionEvent,
    HealthEvent,
    Image,
    ImageRef,
    PowerLossEvent,
    RejectReason,
    RevokeExemptionEvent,
    SLOTS,
    SLOT_A,
    SLOT_B,
    TrialBootEvent,
    AuditInput,
    to_plain,
)


# ================================================================ 运行时状态
@dataclass
class ExemptState:
    """一张豁免的生命周期状态（授予/撤回/消费均持久）。"""

    exemption_id: str
    ref: ImageRef
    expires_at: Optional[int]
    granted_at: int
    revoked: bool = False
    revoked_at: Optional[int] = None
    consumed: bool = False
    consumed_at: Optional[int] = None


@dataclass
class SlotRuntime:
    ref: Optional[ImageRef] = None
    confirmed: bool = False
    bootable: bool = True
    marked_success: bool = False  # 易失：标成功但确认尚未落定


@dataclass
class Candidate:
    """当前试启动（易失）。健康证明绑定的三元要素全部在此。"""

    slot: str
    ref: ImageRef
    build: int
    seq: int
    exempt_id: Optional[str]
    marked_success: bool = False


@dataclass
class AuditorState:
    min_gen: int
    boot_attempts: int = 0
    slots: dict[str, SlotRuntime] = field(default_factory=dict)
    last_confirmed: Optional[ImageRef] = None
    exemptions: dict[str, ExemptState] = field(default_factory=dict)
    candidate: Optional[Candidate] = None          # 易失
    bricked: bool = False
    # 当前运行槽（持久）：唯一可作为断电恢复目标的已确认槽；
    # 仅在确认落定时切换。None 表示设备尚无已确认运行槽。
    active_slot: Optional[str] = None
    # 持久记账：尝试过的 (槽, 启动序号)，便于追溯（不参与裁决）
    boot_log: list[tuple[str, int]] = field(default_factory=list)

    PERSISTENT_FIELDS = (
        "min_gen",
        "boot_attempts",
        "slots",
        "last_confirmed",
        "exemptions",
        "bricked",
        "active_slot",
        "boot_log",
    )
    VOLATILE_FIELDS = ("candidate",)

    def snapshot(self) -> dict[str, Any]:
        """持久快照：丢弃易失字段；槽内 marked_success 同样易失，单独清空。"""
        data = to_plain(self)
        data["candidate"] = None
        for slot in SLOTS:
            data["slots"][slot]["marked_success"] = False
        return data


# ================================================================ 裁决结果
@dataclass
class Decision:
    index: int
    tick: int
    kind: str
    accepted: bool
    reason: Optional[str] = None
    detail: str = ""


@dataclass
class RecoveryReport:
    cutpoint: Optional[int]          # None 表示显式 PowerLossEvent
    tick: int
    recoverable: bool
    reason: Optional[str]
    old_slot: Optional[str]
    candidate_slot: Optional[str]
    fell_back: bool


# ================================================================ 引擎
class SecureBootAuditor:
    def __init__(self, bundle: AuditInput):
        bundle.validate()
        self.bundle = bundle
        self.images: dict[str, list[Image]] = {}
        for img in bundle.images:
            self.images.setdefault(img.image_id, []).append(img)

        self.state = AuditorState(min_gen=bundle.initial_min_gen)
        for slot in SLOTS:
            init = bundle.slots.get(slot)
            self.state.slots[slot] = SlotRuntime(
                ref=init.ref if init else None,
                confirmed=init.confirmed if init else False,
                bootable=True,
            )
        # 初始当前运行槽：取初始已确认的槽（正常输入至多一个）
        confirmed_slots = [s for s in SLOTS if self.state.slots[s].confirmed]
        self.state.active_slot = confirmed_slots[0] if confirmed_slots else None

        self.decisions: list[Decision] = []
        self.recoveries: list[RecoveryReport] = []
        self._checkpoints: dict[int, dict[str, Any]] = {}
        self._next_cut: int = 0

    # ------------------------------------------------------------ 镜像解析
    def _resolve(self, ref: ImageRef) -> tuple[Optional[Image], Optional[RejectReason]]:
        """解析引用。同号换摘要（build 命中、digest 不符）单独报 DIGEST_MISMATCH。"""
        same_id = self.images.get(ref.image_id, [])
        if not same_id:
            return None, RejectReason.UNKNOWN_IMAGE
        exact = next((im for im in same_id if ref.matches(im)), None)
        if exact is not None:
            return exact, None
        if any(im.build == ref.build for im in same_id):
            return None, RejectReason.DIGEST_MISMATCH
        return None, RejectReason.UNKNOWN_IMAGE

    def _slot_image(self, slot: str) -> tuple[Optional[Image], Optional[RejectReason]]:
        sr = self.state.slots[slot]
        if sr.ref is None:
            return None, RejectReason.SLOT_EMPTY
        return self._resolve(sr.ref)

    # ------------------------------------------------------------ 豁免裁决
    def _adjudicate_exemption(
        self, ref: ImageRef, tick: int
    ) -> tuple[Optional[str], Optional[RejectReason]]:
        """在使用点按事件顺序裁决。

        多张豁免指向同一镜像时，只要还有一张可用就应放行；全部不可用才拒绝，
        原因按 撤回 > 过期 > 已消费 的优先级报告。可用者中取最早授予的一张。
        """
        matches = [
            ex for ex in self.state.exemptions.values() if ex.ref.as_tuple() == ref.as_tuple()
        ]
        if not matches:
            return None, RejectReason.NO_MATCHING_EXEMPTION

        usable = [
            ex for ex in matches
            if not ex.revoked
            and not ex.consumed
            and (ex.expires_at is None or tick <= ex.expires_at)
        ]
        if usable:
            chosen = min(usable, key=lambda ex: ex.granted_at)
            return chosen.exemption_id, None

        if any(ex.revoked for ex in matches):
            return None, RejectReason.EXEMPTION_REVOKED
        if any(ex.expires_at is not None and tick > ex.expires_at for ex in matches):
            return None, RejectReason.EXEMPTION_EXPIRED
        return None, RejectReason.EXEMPTION_CONSUMED

    # ------------------------------------------------------------ 主入口
    def run(self, upto: Optional[int] = None) -> "SecureBootAuditor":
        """重放全部（或前 ``upto`` 个）事件。"""
        end = len(self.bundle.events) if upto is None else min(upto, len(self.bundle.events))
        while self._next_cut < end:
            self._process(self._next_cut)
            self._next_cut += 1
        return self

    def run_to(self, index: int) -> "SecureBootAuditor":
        """重放到事件下标 index（含）。"""
        return self.run(upto=index + 1)

    def _reject(self, idx: int, ev: Event, reason: RejectReason, detail: str = "") -> Decision:
        d = Decision(idx, ev.tick, ev.kind, False, reason.value, detail)
        self.decisions.append(d)
        return d

    def _accept(self, idx: int, ev: Event, detail: str = "") -> Decision:
        d = Decision(idx, ev.tick, ev.kind, True, None, detail)
        self.decisions.append(d)
        return d

    def _process(self, idx: int) -> Decision:
        ev = self.bundle.events[idx]
        if self.state.bricked:
            return self._reject(idx, ev, RejectReason.NO_CONFIRMED_SLOT, "设备已处于不可恢复状态")

        if isinstance(ev, FlashEvent):
            return self._do_flash(idx, ev)
        if isinstance(ev, TrialBootEvent):
            return self._do_trial(idx, ev)
        if isinstance(ev, HealthEvent):
            return self._do_health(idx, ev)
        if isinstance(ev, ConfirmEvent):
            return self._do_confirm(idx, ev)
        if isinstance(ev, GrantExemptionEvent):
            return self._do_grant(idx, ev)
        if isinstance(ev, RevokeExemptionEvent):
            return self._do_revoke(idx, ev)
        if isinstance(ev, PowerLossEvent):
            self._recover(ev.tick, cutpoint=None)
            return self._accept(idx, ev, "断电事件已处理（恢复裁决另见 recoveries）")
        return self._reject(idx, ev, RejectReason.INVALID_INPUT, "未知事件类型")

    # ------------------------------------------------------------ 各事件
    def _do_flash(self, idx: int, ev: FlashEvent) -> Decision:
        image, err = self._resolve(ev.ref)
        if err is not None:
            return self._reject(idx, ev, err, f"引用 {ev.ref.as_tuple()} 无法解析")
        sr = self.state.slots[ev.slot]
        # 刷写覆盖：丢弃旧候选/成功标记；刷入内容默认未确认、可启动
        if self.state.candidate and self.state.candidate.slot == ev.slot:
            self.state.candidate = None
        sr.ref = ImageRef(image.image_id, image.build, image.digest)
        sr.confirmed = False
        sr.bootable = True
        sr.marked_success = False
        return self._accept(idx, ev, f"槽 {ev.slot} 刷入 build={image.build}")

    def _do_trial(self, idx: int, ev: TrialBootEvent) -> Decision:
        st = self.state
        sr = st.slots[ev.slot]

        image, err = self._slot_image(ev.slot)
        if err is not None:
            return self._reject(idx, ev, err)
        if not sr.bootable:
            return self._reject(idx, ev, RejectReason.SLOT_NOT_BOOTABLE,
                                f"槽 {ev.slot} 已被恢复流程标记不可启动")
        if ev.seq != st.boot_attempts + 1:
            return self._reject(
                idx, ev, RejectReason.TRIAL_SEQ_MISMATCH,
                f"声称 seq={ev.seq}，期望 {st.boot_attempts + 1}",
            )
        if not image.approved:
            return self._reject(
                idx, ev, RejectReason.SIGNATURE_NOT_APPROVED,
                f"镜像 {image.image_id} build={image.build} digest={image.digest} 验签未批准",
            )

        # 回滚边界
        exempt_id: Optional[str] = None
        if image.security_gen < st.min_gen:
            exempt_id, err = self._adjudicate_exemption(sr.ref, ev.tick)
            if err is not None:
                return self._reject(
                    idx, ev, err,
                    f"gen={image.security_gen} < min_gen={st.min_gen}，豁免不可用",
                )

        # 放行：新试启动取代未确认的旧候选（旧候选视为失败，易失丢弃）
        st.boot_attempts += 1
        st.boot_log.append((ev.slot, ev.seq))
        st.candidate = Candidate(
            slot=ev.slot, ref=sr.ref, build=image.build,
            seq=ev.seq, exempt_id=exempt_id,
        )
        for slot in SLOTS:
            st.slots[slot].marked_success = False
        detail = f"试启动槽 {ev.slot} build={image.build} seq={ev.seq}"
        if exempt_id:
            # 消费即持久记账：单次启动，断电后也不能复用
            ex = st.exemptions[exempt_id]
            ex.consumed = True
            ex.consumed_at = ev.tick
            detail += f"（紧急豁免 {exempt_id}，已消费）"
        return self._accept(idx, ev, detail)

    def _do_health(self, idx: int, ev: HealthEvent) -> Decision:
        st = self.state
        cand = st.candidate
        if cand is None:
            return self._reject(idx, ev, RejectReason.NO_ACTIVE_TRIAL)
        if ev.slot != cand.slot:
            return self._reject(idx, ev, RejectReason.HEALTH_SLOT_MISMATCH,
                                f"证明槽 {ev.slot} ≠ 试启动槽 {cand.slot}")
        if ev.build != cand.build:
            return self._reject(idx, ev, RejectReason.HEALTH_BUILD_MISMATCH,
                                f"证明 build={ev.build} ≠ 试启动 build={cand.build}")
        if ev.seq != cand.seq:
            return self._reject(idx, ev, RejectReason.HEALTH_SEQ_MISMATCH,
                                f"证明 seq={ev.seq} ≠ 本次启动 seq={cand.seq}")

        cand.marked_success = True
        st.slots[cand.slot].marked_success = True
        return self._accept(idx, ev,
                            f"健康证明绑定 槽={cand.slot} build={cand.build} seq={cand.seq}")

    def _do_confirm(self, idx: int, ev: ConfirmEvent) -> Decision:
        st = self.state
        cand = st.candidate
        if cand is None or not cand.marked_success:
            return self._reject(idx, ev, RejectReason.NO_PENDING_CONFIRMATION)
        if ev.slot != cand.slot:
            return self._reject(idx, ev, RejectReason.CONFIRM_SLOT_MISMATCH,
                                f"确认槽 {ev.slot} ≠ 候选槽 {cand.slot}")

        image, err = self._resolve(cand.ref)
        # 候选引用来自槽内且试启动时已解析成功，这里属于防御性检查
        if err is not None:
            return self._reject(idx, ev, err)

        # 确认落定：持久记录更新
        sr = st.slots[cand.slot]
        sr.confirmed = True
        sr.marked_success = False
        sr.bootable = True
        st.last_confirmed = ImageRef(image.image_id, image.build, image.digest)
        # 只有确认写入持久记录后才能提高代数；只升不降，豁免启动也不改变边界
        if image.security_gen > st.min_gen:
            st.min_gen = image.security_gen
        # 确认落定后该槽才成为当前运行槽（恢复目标）
        st.active_slot = cand.slot
        st.candidate = None
        return self._accept(
            idx, ev,
            f"槽 {cand.slot} build={image.build} 确认落定，min_gen={st.min_gen}",
        )

    def _do_grant(self, idx: int, ev: GrantExemptionEvent) -> Decision:
        if ev.exemption_id in self.state.exemptions:
            return self._reject(idx, ev, RejectReason.EXEMPTION_DUPLICATE, ev.exemption_id)
        # 引用必须可解析；未批准镜像即使有豁免也无法试启动（验签优先）
        _, err = self._resolve(ev.ref)
        if err is not None:
            return self._reject(idx, ev, err)
        self.state.exemptions[ev.exemption_id] = ExemptState(
            exemption_id=ev.exemption_id,
            ref=ev.ref,
            expires_at=ev.expires_at,
            granted_at=ev.tick,
        )
        return self._accept(idx, ev, f"豁免 {ev.exemption_id} 授予 {ev.ref.as_tuple()}")

    def _do_revoke(self, idx: int, ev: RevokeExemptionEvent) -> Decision:
        ex = self.state.exemptions.get(ev.exemption_id)
        if ex is None:
            return self._reject(idx, ev, RejectReason.UNKNOWN_EXEMPTION, ev.exemption_id)
        ex.revoked = True
        ex.revoked_at = ev.tick
        return self._accept(idx, ev, f"豁免 {ev.exemption_id} 已撤回")

    # ------------------------------------------------------------ 断电恢复
    def _recover(self, tick: int, cutpoint: Optional[int]) -> RecoveryReport:
        """断电恢复：只依据当前（从原输入重放得到的）状态裁决。

        规则：未确认的试启动镜像永远不能成为恢复目标。

        * 无在途候选 → 普通重启，清空易失状态，无回退；
        * 有候选但当前运行槽不存在/未确认 → 不可恢复（砖化）；
        * 候选就在当前运行槽（刷写覆盖了运行槽）→ 旧镜像已被覆盖，砖化；
        * 候选在另一槽 → 回当前运行槽：校验其镜像代数不低于持久边界，
          通过则候选槽标记不可启动、清除在途候选；不通过则砖化。
        """
        st = self.state
        cand = st.candidate
        cand_slot = cand.slot if cand else None

        def report(recoverable: bool, reason: Optional[RejectReason],
                   old_slot: Optional[str], fell_back: bool) -> RecoveryReport:
            r = RecoveryReport(
                cutpoint=cutpoint, tick=tick, recoverable=recoverable,
                reason=reason.value if reason else None,
                old_slot=old_slot, candidate_slot=cand_slot, fell_back=fell_back,
            )
            self.recoveries.append(r)
            return r

        def clear_volatile() -> None:
            for slot in SLOTS:
                st.slots[slot].marked_success = False

        # 无在途候选：普通重启
        if cand is None:
            clear_volatile()
            return report(True, None, None, False)

        active = st.active_slot
        active_sr = st.slots[active] if active is not None else None

        # 候选与运行槽同槽：刷写已覆盖旧镜像，无槽可回（优先于确认标记检查，
        # 因为刷写本身会清掉该槽的 confirmed 标记）
        if active is not None and cand.slot == active:
            st.bricked = True
            st.candidate = None
            clear_volatile()
            return report(False, RejectReason.OLD_SLOT_NOT_CONFIRMED, active, False)

        # 没有可作为恢复目标的已确认运行槽
        if active is None or active_sr is None or not active_sr.confirmed:
            st.bricked = True
            st.candidate = None
            clear_volatile()
            return report(False, RejectReason.NO_CONFIRMED_SLOT, active, False)

        active_image, _ = self._resolve(active_sr.ref)
        if active_image is None or active_image.security_gen < st.min_gen:
            st.bricked = True
            st.candidate = None
            clear_volatile()
            return report(False, RejectReason.OLD_SLOT_BELOW_MIN_GEN, active, False)

        # 回当前运行槽：候选槽标记不可启动，清除在途候选与全部易失成功标记
        st.slots[cand.slot].bootable = False
        st.slots[cand.slot].marked_success = False
        st.slots[cand.slot].confirmed = False
        clear_volatile()
        st.candidate = None
        return report(True, None, active, True)

    def inject_power_loss(self, after_index: int) -> RecoveryReport:
        """恢复切点：在事件 ``after_index`` 处理完之后注入断电（最多 4 次）。"""
        if len(self.recoveries) >= MAX_RECOVERY_CUTPOINTS:
            raise RuntimeError(f"恢复切点超过上限 {MAX_RECOVERY_CUTPOINTS}")
        self.run_to(after_index)
        tick = self.bundle.events[after_index].tick
        return self._recover(tick=tick + 1, cutpoint=after_index)

    # ------------------------------------------------------------ 检查点
    def checkpoint(self, after_index: int) -> dict[str, Any]:
        """在指定事件后生成持久检查点（含 SHA-256 指纹）。"""
        self.run_to(after_index)
        snap = self.state.snapshot()
        payload = {
            "after_index": after_index,
            "tick": self.bundle.events[after_index].tick,
            "state": snap,
        }
        payload["fingerprint"] = self._fingerprint(payload)
        self._checkpoints[after_index] = copy.deepcopy(payload)
        return copy.deepcopy(payload)

    @staticmethod
    def _fingerprint(payload: dict[str, Any]) -> str:
        body = json.dumps(
            {k: v for k, v in payload.items() if k != "fingerprint"},
            sort_keys=True, ensure_ascii=False,
        )
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    def verify_checkpoint(self, cp: dict[str, Any]) -> tuple[bool, str]:
        """从检查点验证状态：先核指纹，再与从原输入重放到同一位置的状态对拍。"""
        expected_fp = cp.get("fingerprint")
        actual_fp = self._fingerprint({k: v for k, v in cp.items() if k != "fingerprint"})
        if expected_fp != actual_fp:
            return False, "指纹不匹配：检查点内容被篡改或损坏"

        idx = cp["after_index"]
        fresh = SecureBootAuditor(self.bundle).run_to(idx)
        if fresh.state.snapshot() != cp["state"]:
            return False, f"检查点状态与原输入重放结果不一致（after_index={idx}）"
        return True, f"检查点验证通过（after_index={idx}, tick={cp['tick']}）"

    # ------------------------------------------------------------ 对拍支持
    def comparable_state(self) -> dict[str, Any]:
        """归一化状态，供参考实现逐步对拍（只含可裁决语义，不含展示细节）。"""
        st = self.state
        return {
            "min_gen": st.min_gen,
            "boot_attempts": st.boot_attempts,
            "last_confirmed": None if st.last_confirmed is None else st.last_confirmed.as_tuple(),
            "active_slot": st.active_slot,
            "candidate": None
            if st.candidate is None
            else (st.candidate.slot, st.candidate.build, st.candidate.seq,
                  st.candidate.marked_success, st.candidate.exempt_id),
            "slots": {
                s: (
                    None if st.slots[s].ref is None else st.slots[s].ref.as_tuple(),
                    st.slots[s].confirmed,
                    st.slots[s].bootable,
                    st.slots[s].marked_success,
                )
                for s in SLOTS
            },
            "exemptions": {
                k: (v.ref.as_tuple(), v.expires_at, v.revoked, v.consumed)
                for k, v in sorted(st.exemptions.items())
            },
            "bricked": st.bricked,
        }

    def comparable_decisions(self) -> list[tuple[bool, Optional[str]]]:
        return [(d.accepted, d.reason) for d in self.decisions]
