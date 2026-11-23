"""回放普通蓝牙断开、设备代理离场和服务代理销毁，保留同一轮连接任务。"""

# ruff: noqa: E402
import json
import sys
from pathlib import Path

from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from mgu_lab import carrier227, exit227, gap227, proxy227
from mgu_lab.choice223 import attempt, teardown
from mgu_lab.command227 import Pending
from mgu_lab.firmware import DEFAULT_ROOT, DIGESTS, RAM, SEQUENCER, SP, _Machine
from mgu_lab.release225 import A, experiment
from mgu_lab.phone import production_phone
from tools.run_cb227 import phone_receipt


def check(value, message):
    if not value:
        raise ValueError(message)


class Dispatch:
    """跨 CommonAPI 边界提供合成代理对象；匹配、取消、遍历、擦除运行原代码。"""

    def __init__(self, version):
        self.pending = Pending(version)
        self.pending.seed(77)
        self.m = m = self.pending.m
        self.manager = self.pending.base + 8
        self.key = RAM + 0x13000
        m.put(self.pending.node + 0x28, self.key)
        # 单节点红黑树的后继是头结点，外置 libstdc++ 不在本 ELF 中。
        increment = next(
            a
            for a, n in m.imports.items()
            if n == "_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base"
        )

        def next_node(uc, _pc, _size, _user):
            check(m.reg(0) == self.pending.node, "出现夹具不支持的第二个树节点")
            m.reg(0, self.pending.header)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

        m.uc.hook_add(UC_HOOK_CODE, next_node, begin=increment, end=increment)
        rebalance = next(
            a
            for a, n in m.imports.items()
            if n == "_ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_"
        )

        def unlink(uc, _pc, _size, _user):
            head = self.pending.header
            check(
                (m.reg(0), m.reg(1), m.read(head + 32, 8))
                == (self.pending.node, head, 1),
                "非单节点删除",
            )
            m.put(head + 8, 0)
            m.put(head + 16, head)
            m.put(head + 24, head)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

        m.uc.hook_add(UC_HOOK_CODE, unlink, begin=rebalance, end=rebalance)
        self.head = self.manager + 0x48
        for offset in (16, 24):
            m.put(self.head + offset, self.head)
        self.site = m.symbol("_ZN22PendingCallbackManager17dispatchCallbacksE")
        self.end = RAM + 0x12F00
        # 记录树为真实红黑树布局；回调函数体在另一个 VM 上用该轮保存的闭包接续。
        self.fallback = m.symbol("_ZN11CAPIWrapper7connectE") + 0xCEC
        m.run("connect.bindFallbackResult", self.fallback, self.fallback + 8)
        self.result = m.read(SP + 0xA8, 4)
        check(self.result == 2, "服务请求绑定的离场回调结果有变化")

    def deliver(self, pointer):
        m, f = self.m, self.site
        m.uc.reg_write(UC_ARM64_REG_SP, SP)
        m.uc.reg_write(UC_ARM64_REG_LR, self.end)
        out = RAM + 0x13200
        m.put(out, pointer)
        m.reg(0, self.manager)
        m.reg(1, out)
        # 只略去两个分支的日志格式化和输出；保留代理相等、撤销集合和擦除操作。
        skips = {}
        for start, end in [(0xD0, 0x12C), (0x158, 0x1B4)]:
            for off in range(start, end, 4):
                x = f + off
                if not any(a <= x <= b for a, b, _ in m.uc.mem_regions()):
                    m._load_page(x)
                if m.read(x, 4) >> 26 == 37:
                    skips[x] = None
        callbacks = []

        def invoke():
            check(m.reg(0) == self.pending.node + 0x38, "回调未来自原命令记录")
            callbacks.append(self.result)

        skips[f + 0x1C0] = invoke
        m.run("dispatchCallbacks.matchProxyInvokeErase", f, self.end, stubs=skips)
        return callbacks


def wiring(version):
    im = proxy227.image(version)
    manager = "22PendingCallbackManager"
    rows = {}
    for key, caller, offset, collection, callee in [
        ("connect", "11CAPIWrapper7connectE", 0xCD4, 0x268, "11addCallbackE"),
        (
            "device-down",
            "11CAPIWrapper9deviceSub",
            0x69C,
            0x118,
            "17dispatchCallbacksE",
        ),
        (
            "device-unavailable",
            "11CAPIWrapper11deviceAvail",
            0xF18,
            0x118,
            "17dispatchCallbacksE",
        ),
        (
            "service-destroy",
            "11CAPIWrapper14serviceDestroy",
            0x3F8,
            0x268,
            "17dispatchCallbacksE",
        ),
    ]:
        pc = im.sym(caller)
        instruction = next(proxy227.DIS.disasm(im.data(pc + offset, 4), pc + offset))
        check(
            instruction.mnemonic == "add"
            and instruction.op_str == f"x0, x0, #{collection:#x}",
            key,
        )
        rows[key] = {
            "map": hex(collection),
            "lookup": hex(pc + offset),
            "dispatch_or_register": im.calls(caller, manager + callee),
        }
    return rows


def lower_disconnects(version):
    rows = []
    for reason in (0x13, 0x22, 0x16):
        for service in (False, True):
            record = [(A, "SPP")] if service else []
            step = experiment(version, "acl", record, [("acl", {"reason": reason})])[
                "steps"
            ][0]
            events = [entry["stage"] for entry in step["sites"]]
            expected = (
                [] if reason == 0x22 else ["stored_acl" if service else "router_submit"]
            )
            check(
                events == expected
                and bool(step["after"]) == (events == ["stored_acl"]),
                step,
            )
            rows.append(
                {
                    "input_reason": hex(reason),
                    "record_connected": service,
                    "events": events,
                    "pending_after": bool(step["after"]),
                }
            )
    return rows


def client_budget(version):
    m = Pending(version).m
    im = proxy227.image(version)
    ctor = m.symbol("_ZN11CAPIWrapperC2E")
    size = next(s for pc, s in im.syms.values() if pc == ctor and s)
    sites = [
        i.address
        for i in proxy227.DIS.disasm(im.data(ctor, size), ctor)
        if i.mnemonic == "str" and i.op_str == "x1, [x0, #0x4e0]"
    ]
    check(len(sites) == 1, sites)
    obj = RAM + 0x14000
    m.put(SP + 0x18, obj)
    site = sites[0]
    m.run("wrapper.initializeConnectBudget", site - 8, site + 4)
    connect = m.symbol("_ZN11CAPIWrapper7connectE")
    m.put(SP + 0x58, obj)
    m.run("connect.CommonAPICallInfo", connect + 0x54, connect + 0x64)
    budget = m.reg(1)
    m.put(SP + 0x4C, 5, 4)
    selected = m.run(
        "connect.cap5UsesPreviouslyConstructedBudget",
        connect + 0xC44,
        connect + 0xC5C,
        connect + 0xC88,
    )
    check(budget == 10000 and selected == connect + 0xC88, (budget, selected))
    return {
        "constructor": hex(site),
        "connect_argument": hex(connect + 0x64),
        "initial_ms": budget,
    }


def acl_down(m):
    # 复用 223 已识别的 cbConnected 配对设备赋值段；Connected 本轮从 true 变成 false。
    state = RAM + 0x13800
    m.put(SP + 0x10, state)
    m.put(state, 0, 1)
    record = SP + 0xB8 + 0x10
    m.put(record + 0x121, 1, 1)
    site = m.address(0x761A9C, 0x750AE0)
    setter = m.address(0x11316E0, 0x1105E78)
    m.run("cbConnected.writeFalse", site, site + 0x20, stubs={setter + 0x2C: 100})
    check(m.read(record + 0x121, 1) == 0, "设备连接状态未清除")


def run(version, helper, lower, proxies, name, events, next_proxy, expected):
    m = _Machine(DEFAULT_ROOT, version)
    record = teardown(m, DEFAULT_ROOT, version, "clean")["initial"]
    m.proxy_dial = lambda _: proxy227.dial(m, proxies["target_available"])
    check(attempt(m, "auto", record)["dial_requested"], "未提交原始自动请求")
    saved = exit227.capture(m)
    pending = Dispatch(version)
    rows = []
    for event in events:
        callback = []
        if event == "acl":
            acl_down(m)
        else:
            key = (
                pending.key
                + {
                    "device-sub": 0x20,
                    "device-avail": 0x20,
                    "different-service": 0x40,
                    "new-same-name-service": 0x60,
                    "original-service": 0,
                }[event]
            )
            callback = pending.deliver(key)
            for result in callback:
                exit227.apply(
                    m,
                    "iap-result",
                    result=result,
                    source="backend",
                    callback=saved["callback"],
                )
        rows.append(
            {
                "input": event,
                "callback": callback,
                "command_pending": pending.m.read(pending.pending.header + 32, 8),
                "active_device": m.read(SEQUENCER + 0xCA, 2),
            }
        )
    m.proxy_dial = lambda _: proxy227.dial(m, proxies[next_proxy])
    click = attempt(m, "list", record)
    check(click["outcome"] == expected, (name, rows, click["outcome"]))
    receipt = phone_receipt(
        version, lower["ready"] if click["dial_requested"] else None, helper
    )
    check(receipt["ok"] == (expected == "dial-requested"), name)
    return {
        "name": name,
        "auto_selected": saved["device_id"],
        "events": rows,
        "first_click": click["outcome"],
        "receipt": receipt,
    }


def main():
    versions = {}
    with production_phone(LAB.parent / "HyperCarBridge-145A", check_samples=False) as (
        helper,
        _,
    ):
        for v in DIGESTS:
            lower = carrier227.cases(DEFAULT_ROOT, v)
            fields = lower["failed"]["gap_bridge"]["gap_response"]["fields"]
            decoded = gap227.decode(v, fields["error"], fields=fields, marked=False)
            check(
                decoded["end"] == "retire" and decoded["callback_error"] is None,
                "测试前提未复现",
            )
            proxies = proxy227.cases(v)
            common = ["acl", "device-sub", "device-avail"]
            cases = [
                ("仅普通断链", ["acl"], "target_available", "sequence-active"),
                (
                    "断链再交付两类设备离场",
                    common,
                    "target_available",
                    "sequence-active",
                ),
                (
                    "其他服务销毁",
                    [*common, "different-service"],
                    "target_available",
                    "sequence-active",
                ),
                (
                    "同名新对象销毁",
                    [*common, "new-same-name-service"],
                    "target_available",
                    "sequence-active",
                ),
                (
                    "原服务销毁后未重建",
                    [*common, "original-service"],
                    "destroyed",
                    "missing-proxy",
                ),
                (
                    "原服务销毁后重建",
                    [*common, "original-service"],
                    "target_available",
                    "dial-requested",
                ),
                (
                    "原服务重复通知",
                    [*common, "original-service", "original-service"],
                    "target_available",
                    "dial-requested",
                ),
            ]
            rows = [run(v, helper, lower, proxies, *case) for case in cases]
            versions[v] = {
                "wiring": wiring(v),
                "gap": decoded["end"],
                "controller_release": lower_disconnects(v),
                "client_budget": client_budget(v),
                "cases": rows,
            }
    first, second = versions.values()
    check(first["cases"] == second["cases"], "两版结果不一致")
    path = LAB / "out/228/c-retirement.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {"firmware": DIGESTS, "versions": versions}, ensure_ascii=False, indent=2
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"双固件各 {len(first['cases'])} 个连续场景通过，逐事件结果保存于 {path}")


if __name__ == "__main__":
    main()
