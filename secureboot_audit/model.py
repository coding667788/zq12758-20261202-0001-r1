"""离线安全启动审计器 —— 数据模型。

输入由测试构造，包含：

* 镜像目录：构建号、清单摘要、验签结论（批准/不批准）、安全代数；
* A/B 两个槽的初始镜像引用与确认状态；
* 持久最低安全代数（anti-rollback 边界）；
* 事件流：刷写、试启动、健康证明、确认、紧急降级豁免的授予/撤回、断电。

验签结论视为输入给定（``Image.approved``），审计器不做密码学验签，
只依据该字段与回滚边界裁决。

规模约束：最多 6 镜像、18 事件、4 次恢复切点。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


# ---------------------------------------------------------------- 规模约束
MAX_IMAGES = 6
MAX_EVENTS = 18
MAX_RECOVERY_CUTPOINTS = 4

SLOT_A = "A"
SLOT_B = "B"
SLOTS = (SLOT_A, SLOT_B)


class RejectReason(str, Enum):
    """每次拒绝的原因。字符串值即稳定的机器可读编码。"""

    # 引用解析 / 验签
    UNKNOWN_IMAGE = "unknown_image"                 # 镜像目录中找不到该 image_id+build
    DIGEST_MISMATCH = "digest_mismatch"             # 同号换摘要：build 相同但 digest 对不上
    SIGNATURE_NOT_APPROVED = "signature_not_approved"  # 验签结论为不批准

    # 槽位状态
    SLOT_EMPTY = "slot_empty"
    SLOT_NOT_BOOTABLE = "slot_not_bootable"         # 恢复后候选槽被标记不可启动

    # 试启动序号
    TRIAL_SEQ_MISMATCH = "trial_seq_mismatch"

    # 回滚边界 / 豁免
    ROLLBACK_BELOW_MIN_GEN = "rollback_below_min_gen"
    NO_MATCHING_EXEMPTION = "no_matching_exemption"
    EXEMPTION_DUPLICATE = "exemption_duplicate"
    UNKNOWN_EXEMPTION = "unknown_exemption"
    EXEMPTION_REVOKED = "exemption_revoked"
    EXEMPTION_EXPIRED = "exemption_expired"
    EXEMPTION_CONSUMED = "exemption_consumed"

    # 健康证明绑定（槽 + 构建号 + 本次启动序号）
    NO_ACTIVE_TRIAL = "no_active_trial"
    HEALTH_SLOT_MISMATCH = "health_slot_mismatch"
    HEALTH_BUILD_MISMATCH = "health_build_mismatch"
    HEALTH_SEQ_MISMATCH = "health_seq_mismatch"

    # 确认
    NO_PENDING_CONFIRMATION = "no_pending_confirmation"
    CONFIRM_SLOT_MISMATCH = "confirm_slot_mismatch"

    # 断电恢复
    OLD_SLOT_NOT_CONFIRMED = "old_slot_not_confirmed"
    OLD_SLOT_BELOW_MIN_GEN = "old_slot_below_min_gen"
    NO_CONFIRMED_SLOT = "no_confirmed_slot"

    # 输入约束
    LIMIT_EXCEEDED = "limit_exceeded"
    INVALID_INPUT = "invalid_input"


# ---------------------------------------------------------------- 镜像与引用
@dataclass(frozen=True)
class Image:
    """镜像目录条目。``approved`` 即测试给定的验签结论。"""

    image_id: str
    build: int
    digest: str
    security_gen: int
    approved: bool


@dataclass(frozen=True)
class ImageRef:
    """槽位/事件中对镜像的引用：身份由 (image_id, build, digest) 三元组确定。"""

    image_id: str
    build: int
    digest: str

    def matches(self, image: Image) -> bool:
        return (
            self.image_id == image.image_id
            and self.build == image.build
            and self.digest == image.digest
        )

    def as_tuple(self) -> tuple[str, int, str]:
        return (self.image_id, self.build, self.digest)


@dataclass(frozen=True)
class SlotInit:
    """槽的初始内容。``confirmed=True`` 表示该镜像是已落定的持久记录。"""

    ref: Optional[ImageRef] = None
    confirmed: bool = False


# ---------------------------------------------------------------- 事件
class Event:
    """事件基类。``tick`` 为事件顺序时间戳，缺省由输入按序号补齐。"""

    kind: str = "event"
    tick: Optional[int]


@dataclass(frozen=True)
class FlashEvent(Event):
    """把镜像引用刷入槽位（覆盖旧内容，清除确认标记）。"""

    slot: str
    ref: ImageRef
    tick: Optional[int] = None
    kind: str = "flash"


@dataclass(frozen=True)
class TrialBootEvent(Event):
    """试启动。``seq`` 为事件声称的本次启动序号，须等于既有尝试数 + 1。"""

    slot: str
    seq: int
    tick: Optional[int] = None
    kind: str = "trial_boot"


@dataclass(frozen=True)
class HealthEvent(Event):
    """成功健康证明，必须同时绑定槽、构建号和本次启动序号。"""

    slot: str
    build: int
    seq: int
    tick: Optional[int] = None
    kind: str = "health"


@dataclass(frozen=True)
class ConfirmEvent(Event):
    """请求把候选槽的成功试启动写入持久确认记录。"""

    slot: str
    tick: Optional[int] = None
    kind: str = "confirm"


@dataclass(frozen=True)
class GrantExemptionEvent(Event):
    """授予紧急降级豁免：仅限单次启动指定镜像，``expires_at`` 后过期。"""

    exemption_id: str
    ref: ImageRef
    expires_at: Optional[int]
    tick: Optional[int] = None
    kind: str = "grant_exemption"


@dataclass(frozen=True)
class RevokeExemptionEvent(Event):
    """撤回豁免（按事件顺序在使用点之前生效）。"""

    exemption_id: str
    tick: Optional[int] = None
    kind: str = "revoke_exemption"


@dataclass(frozen=True)
class PowerLossEvent(Event):
    """断电。恢复逻辑须从原输入判明能否回到旧槽。"""

    tick: Optional[int] = None
    kind: str = "power_loss"


# ---------------------------------------------------------------- 输入束
@dataclass
class AuditInput:
    """一次离线审计的完整输入。"""

    images: list[Image]
    events: list[Event]
    initial_min_gen: int = 0
    slots: dict[str, SlotInit] = field(
        default_factory=lambda: {SLOT_A: SlotInit(), SLOT_B: SlotInit()}
    )
    max_images: int = MAX_IMAGES
    max_events: int = MAX_EVENTS

    def validate(self) -> None:
        """结构校验；语义裁决（同号换摘要、回滚等）留给引擎产生拒绝记录。"""
        errors: list[str] = []

        if not self.images:
            errors.append("镜像目录为空")
        if len(self.images) > self.max_images:
            errors.append(
                f"镜像数 {len(self.images)} 超过上限 {self.max_images}"
            )
        if len(self.events) > self.max_events:
            errors.append(
                f"事件数 {len(self.events)} 超过上限 {self.max_events}"
            )

        # 同产品线（image_id）可有多个 build；完整三元组重复才是目录歧义
        triples = [(img.image_id, img.build, img.digest) for img in self.images]
        dup = {x for x in triples if triples.count(x) > 1}
        if dup:
            errors.append(f"镜像三元组 (image_id, build, digest) 重复: {sorted(dup)}")

        if set(self.slots) != set(SLOTS):
            errors.append(f"槽位必须恰好为 {SLOTS}，实际为 {sorted(self.slots)}")
        if self.initial_min_gen < 0:
            errors.append("初始最低安全代数不能为负")

        last_tick = 0
        for idx, ev in enumerate(self.events):
            if not isinstance(ev, Event):
                errors.append(f"事件[{idx}] 类型非法: {type(ev)!r}")
                continue
            if ev.tick is None:
                # 冻结 dataclass 不能赋值，用 object.__setattr__ 补齐默认 tick
                object.__setattr__(ev, "tick", idx + 1)
            if ev.tick <= last_tick:
                errors.append(f"事件[{idx}] tick 非严格递增: {ev.tick}")
            last_tick = ev.tick

            if isinstance(ev, FlashEvent) and ev.slot not in SLOTS:
                errors.append(f"事件[{idx}] 槽位非法: {ev.slot}")
            if isinstance(ev, TrialBootEvent) and ev.slot not in SLOTS:
                errors.append(f"事件[{idx}] 槽位非法: {ev.slot}")
            if isinstance(ev, TrialBootEvent) and ev.seq <= 0:
                errors.append(f"事件[{idx}] 启动序号必须为正: {ev.seq}")

        if errors:
            raise ValueError("输入校验失败: " + "; ".join(errors))


def to_plain(obj: Any) -> Any:
    """把 dataclass/枚举/状态对象转成可 JSON 化的普通结构（检查点用）。"""
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    if isinstance(obj, dict):
        return {str(k): to_plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_plain(v) for v in obj]
    if hasattr(obj, "__dataclass_fields__"):
        return {k: to_plain(getattr(obj, k)) for k in obj.__dataclass_fields__}
    raise TypeError(f"不可序列化的对象: {type(obj)!r}")
