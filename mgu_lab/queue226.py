"""搜索退回时，按两版固件的真实截止判断、队首移除和 Idle 循环分派多个请求。"""
import json
from pathlib import Path

from unicorn.arm64_const import UC_ARM64_REG_SP

from .firmware import DEFAULT_ROOT, DIGESTS, RAM, SEQUENCER, SP
from .producer226 import Producer, open_search, submit
from .search import _cancel_and_schedule, _idle_notification


def replay(version, entries, *, idle=True, reentrant=False, leave_on=None):
    m = Producer(DEFAULT_ROOT, version)
    open_search(m, 2)
    p = m.address
    delta = 0x11f6fc0 - p(0x11f6fc0, 0x11caec4)

    def site(new):
        return new - delta

    def callee(call):
        if not any(a <= call <= b for a, b, _ in m.uc.mem_regions()):
            m._load_page(call)
        word = m.read(call, 4)
        if word >> 26 != 0b100101:
            raise ValueError(f"预期 BL {call:#x}")
        return call + 4 * (((word & 0x3ffffff) ^ 0x2000000) - 0x2000000)

    deque = m.deque
    table = m.read(deque + 0x10, 8)
    stride = 0xa0
    # 两个真实生产入口从空 deque 开始排队。仅给自动来源换入时钟，以跨越定时边界。
    for device, role, deadline in entries:
        m.now_ms = 1000 if deadline == 0 else 1000 + deadline - 10000
        result = submit(m, device, role, "AddingNew", automatic=bool(deadline))
        if result["outcome"] != "enqueued":
            raise ValueError(result)
    if m.count_queue() != len(entries):
        raise ValueError("原生入队数量不符")
    m.now_ms = 11000
    m.reset_stack()
    delay = _cancel_and_schedule(m)
    if delay != 0:
        raise ValueError("Idle 任务延时变更")
    m.put(SP + 0x28, SEQUENCER)
    # 操作系统提供的状态对象和 Idle 类型令牌由夹具提供；原生比较与分支执行。
    idle_token = RAM + 0x14000
    # 从 dispatch 的实际调用目标定位谓词内的 cmp，两个映像函数布局一致。
    guard = callee(site(0x11f6ff4)) + 0x6c
    m.reg(19, idle_token if idle else idle_token + 1)
    m.reg(0, idle_token)
    m.run("isIdle.nativeCompare", guard, guard + 0x24,
          stubs={guard + 0x10: None, guard + 0x18: None})
    m.reg(0, m.reg(19))
    gate = m.run("dispatch.entry", site(0x11f6ff8), site(0x11f700c), site(0x11f7058))
    busy = p(0x1ddb480, 0x1d8e9f8)
    if not any(a <= busy <= b for a, b, _ in m.uc.mem_regions()):
        m._load_page(busy)
    m.put(busy, int(reentrant), 1)
    dispatched, expired, note = [], [], None
    if gate == site(0x11f7058):
        gate = m.run("dispatch.busy", gate, site(0x11f706c), site(0x11f70b8))
    if gate == site(0x11f700c) or gate == site(0x11f706c):
        reason = "non-idle" if gate == site(0x11f700c) else "already-dispatching"
        return dict(dispatched=[], expired=[], remaining=len(entries), idle_notification=None, stop=reason)
    gate = m.run("dispatch.empty", gate, site(0x11f70d0), site(0x11f711c))
    if gate == site(0x11f711c):
        m.run("dispatch.markBusy", gate, site(0x11f74d0))
    final_idle = idle
    while gate != site(0x11f70d0):
        m.put(SP + 0x28, SEQUENCER)
        check = m.run("dispatch.loop.queueEmpty", site(0x11f74d0), site(0x11f7550), site(0x11f74f8))
        if check == site(0x11f7550):
            break
        idx = (m.read(deque + 0x10, 8) - table) // stride
        m.put(SP + 0x28, SEQUENCER)
        branch = m.run("front.expiry", site(0x11f7130), site(0x11f7180), site(0x11f72f8))
        valid = branch == site(0x11f72f8)
        if valid:
            copy = site(0x11f7398)
            m.run("front.cloneBoundCallback", copy, copy + 0x1c,
                  stubs={p(0x132e76c, 0x12f9728): RAM + 0x12800})
        else:
            expired.append(idx)
        pop = site(0x11f7454 if valid else 0x11f72a4)
        pop_impl = callee(pop)
        m.run("deque.popFront", pop - 8, pop + 4, stubs={pop_impl + 0x48: None})
        if m.read(deque + 0x10, 8) != table + stride * (idx+1):
            raise ValueError("队列未按原生元素宽度推进")
        if valid:
            m.run("front.invoke", site(0x11f74a4), p(0x11c1730, 0x1196198))
            dispatched.append([m.reg(1), m.read(m.reg(2)+8, 1)])
            if dispatched[-1] != list(entries[idx][:2]):
                raise ValueError("原生派发的目标与绑定时不符")
            m.uc.reg_write(UC_ARM64_REG_SP, SP)
        m.put(SP + 0x28, SEQUENCER)
        final_idle = not (valid and idx == leave_on)
        m.reg(21, idle_token if final_idle else idle_token+1)
        m.reg(0, idle_token)
        m.run("dispatch.afterCallback.compareIdle", site(0x11f7540), site(0x11f7554))
        m.reg(19, 0)
        m.reg(20, 0)
        gate = m.run("dispatch.afterCallback.loop", site(0x11f7554), site(0x11f7130), site(0x11f757c))
        if gate == site(0x11f757c):
            break
    remaining = (m.read(deque + 0x30, 8) - m.read(deque + 0x10, 8)) // stride
    m.reg(19, idle_token if final_idle else idle_token + 1)
    m.reg(0, idle_token)
    gate = m.run("dispatch.tail.compareIdle", site(0x11f75c8), site(0x11f75ec), site(0x11f77e8),
                 stubs={site(0x11f75d8): None, site(0x11f75e0): None})
    if gate == site(0x11f75ec):
        note = _idle_notification(m)
    return dict(dispatched=dispatched, expired=expired, remaining=remaining,
                idle_notification=note, stop="idle" if note else "left-idle")


def cases(version):
    target, media, other = (42, 2, 0), (42, 9, 0), (43, 2, 0)
    plans = {"empty": ([], {}), "target": ([target], {}), "target_nonidle": ([target], {"idle":False}),
             "target_busy": ([target], {"reentrant":True}), "role9_then_target": ([media,target], {}),
             "role9_starts_then_target": ([media,target], {"leave_on":0}),
             "other_then_target": ([other,target], {}), "other_starts_then_target": ([other,target], {"leave_on":0}),
             "expired_then_target": ([(43,2,9999),target], {}), "equal_deadline": ([(42,2,10000)], {}),
             "future_deadline": ([(42,2,10001)], {}), "expired_only": ([(42,2,9999)], {}),
             "target_starts": ([target], {"leave_on":0})}
    rows = {k: replay(version, items, **args) for k,(items,args) in plans.items()}
    wanted = {"empty":[], "target":[[42,2]], "target_nonidle":[], "target_busy":[],
              "role9_then_target":[[42,9],[42,2]], "role9_starts_then_target":[[42,9]],
              "other_then_target":[[43,2],[42,2]], "other_starts_then_target":[[43,2]],
              "expired_then_target":[[42,2]], "equal_deadline":[[42,2]], "future_deadline":[[42,2]],
              "expired_only":[], "target_starts":[[42,2]]}
    for key,r in rows.items():
        remaining = int(key in ("target_nonidle","target_busy","role9_starts_then_target","other_starts_then_target"))
        if (r["dispatched"] != wanted[key] or r["remaining"] != remaining
                or r["expired"] != ([0] if key.startswith("expired") else [])
                or (r["idle_notification"] is not None) != (r["stop"] == "idle")):
            raise ValueError((key,r))
    return rows


if __name__ == "__main__":
    target = Path(__file__).resolve().parents[1] / "out/226/queue.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    data = {v: cases(v) for v in DIGESTS}
    target.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
