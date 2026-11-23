"""双固件 CAPI 能力 5 命令应答和首次列表操作的有界原生回放。"""

# ruff: noqa: E402
import argparse
import json
import sys
from pathlib import Path

from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from mgu_lab import carrier227, exit227, proxy227
from mgu_lab.choice223 import attempt, teardown
from mgu_lab.command227 import Pending
from mgu_lab.phone import production_phone
from tools.run_cb227 import phone_receipt
from mgu_lab.firmware import DEFAULT_ROOT, DIGESTS, RAM, RECORD, SEQUENCER, SP, _Machine


def calls(im, base, slices):
    """只在指定的日志格式化、临时对象清理区跳过调用。"""
    sites = {}
    for begin, end in slices:
        for i in proxy227.DIS.disasm(im.data(base + begin, end - begin), base + begin):
            if i.mnemonic == "bl":
                sites[i.address] = None
    return sites


def callback(
    p, v, token, status, error, *, budget=0, allow=True, previous=0, fire=False
):
    m = p.m
    cb = m.symbol("_ZN11CAPIWrapper9cbConnectE")
    cancel = m.symbol("_ZN22PendingCallbackManager14cancelCallbackE")
    im = proxy227.image(v)
    m.uc.reg_write(UC_ARM64_REG_SP, SP)
    m.uc.mem_write(SP - 0x1500, bytes(0x1500))
    m.put(SP, token, 4)
    m.put(SP + 8, int(allow), 1)
    status_obj, error_obj, name, reply, iface, vtable = [
        p.base + off for off in (0x600, 0x630, 0x660, 0x700, 0x800, 0xA00)
    ]
    m.string(name, name + 0x30, "lab.device42")
    m.put(iface, vtable)
    m.put(status_obj, status, 4)
    m.put(error_obj + 8, error, 1)
    for i, val in enumerate(
        (p.base, status_obj, error_obj, name, 5, reply, 0, previous)
    ):
        m.reg(i, val)

    if not getattr(m, "_cpp_string_copy", False):

        def copy_string(uc, site, size, data):
            dest, src = m.reg(0), m.reg(1)
            val = m._std_string(src)
            assert len(val) < 16
            m.string(dest, dest + 16, val.decode("ascii"))
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

        string = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE"

        def move_string(uc, site, size, data):
            src = m.reg(1)
            copy_string(uc, site, size, data)
            m.string(src, src + 16, "")

        def destroy_string(uc, site, size, data):
            assert m.read(m.reg(0), 8) == m.reg(0) + 16
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

        for suffix, fn in (
            ("C1ERKS4_", copy_string),
            ("C1EOS4_", move_string),
            ("D1Ev", destroy_string),
        ):
            site = next(a for a, n in m.imports.items() if n == string + suffix)
            m.uc.hook_add(UC_HOOK_CODE, fn, begin=site, end=site)
        m._cpp_string_copy = True

    begin = len(m.steps)
    accepted = (
        m.run(
            "cbConnect.consumeIdAndClassify",
            cb,
            cb + 0xE20,
            cb + 0x120,
            stubs=calls(im, cancel, [(0x88, 0x108), (0x1B4, 0x210)]),
        )
        == cb + 0x120
    )
    row = dict(
        token=token,
        status=status,
        error=error,
        retry_budget=budget,
        allow_retry=allow,
        attempt_index=previous,
        accepted=accepted,
        remaining=m.read(p.header + 32, 8),
    )
    if not accepted:
        return row | dict(branch="obsolete-id", steps=m.steps[begin:])

    frame = m.uc.reg_read(UC_ARM64_REG_SP)
    row["initial_classification"] = m.read(frame + 0x8C, 4)

    def lookup():
        assert m.reg(1) == name and m.reg(8) == frame + 0x198
        m.put(m.reg(8) + 8, 42, 2)

    def variant():
        key = m.reg(1)
        assert key in (15, 18)
        # 合成变体输入，额度与延时分别给入对应 getValue 输出指针。
        m.put(m.reg(2), budget if key == 15 else 250, 1 if key == 15 else 2)
        return 1

    stubs = calls(
        im,
        cb,
        [
            (0x120, 0x1DC),
            (0x394, 0x404),
            (0x678, 0x6DC),
            (0x738, 0x810),
            (0x974, 0x9D4),
        ],
    )
    # 外部登记表和服务/状态访问器。后端为 BtConnecting、无其他任务接管、
    # 完全配对；原生比较、分支、重试资格、结果转换均保留。
    for off in (
        0x1E4,
        0x204,
        0x25C,
        0x280,
        0x2D8,
        0x2FC,
        0x31C,
        0x340,
        0x360,
        0x37C,
        0x9DC,
        0x9FC,
    ):
        stubs[cb + off] = iface
    for off in (
        0x1FC,
        0x224,
        0x274,
        0x2A8,
        0x2F0,
        0x310,
        0x334,
        0x354,
        0x370,
        0x65C,
        0x958,
        0x9F4,
    ):
        stubs[cb + off] = None
    stubs.update(
        {cb + 0x21C: lookup, cb + 0x2C0: 0, cb + 0x674: variant, cb + 0x970: variant}
    )
    branches = {
        0x94C: "converted-reply",
        0xBA0: "check-requirements",
        0xB6C: "save-in-progress",
        0xA9C: "schedule-retry",
    }
    # 重试任务的 functor 保存了原始信息；调度器入口是观察终点。
    pc = m.run(
        "cbConnect.selectDelivery",
        cb + 0x120,
        cb + 0xA60,
        *(cb + off for off in branches),
        stubs=stubs,
    )
    if pc == cb + 0xA60:
        for call in (0xA60, 0xA70, 0xA7C):
            if pc != cb + call:
                pc = m.run("cbConnect.bindRetryArguments", pc, cb + call)
            m.construct_tuple(pc)
            m.steps[-1]["stage"] = "cbConnect.constructRetryCallable"
            pc += 4
        pc = m.run("cbConnect.submitTimedRetry", pc, cb + 0xA9C)
    row["branch"] = branches[pc - cb]
    if row["branch"] == "converted-reply":
        assert m.reg(0) == reply
        row["command_result"] = m.reg(1)
    elif row["branch"] == "schedule-retry":
        row.update(retry_delay_ms=m.reg(2), next_attempt=m.read(frame + 0x5A, 1))
        assert row["next_attempt"] == previous + 1 and m.read(m.reg(1), 8)
        if fire:
            task = m.read(m.reg(1), 8)
            vtable = m.read(task, 8)
            wrapper_vtable = m.symbol("_ZTV11CAPIWrapper") + 16
            for address in (vtable, wrapper_vtable):
                if not any(lo <= address <= hi for lo, hi, _ in m.uc.mem_regions()):
                    m._load_page(address)
            m.put(p.base, wrapper_vtable)
            fire_site = m.read(vtable + 16, 8)
            connect = m.symbol("_ZN11CAPIWrapper7connectE")
            m.reg(0, task)
            m.uc.reg_write(UC_ARM64_REG_SP, SP)
            m.run("TimerTask.invokeNativeRetry", fire_site, connect)
            assert m.reg(0) == p.base and m._std_string(m.reg(1)) == b"lab.device42"
            assert (m.reg(2), m.reg(3), m.reg(5), m.reg(6)) == (
                5,
                int(allow),
                0,
                previous + 1,
            )
            row["timer_delivered"] = dict(
                target="CAPIWrapper.connect",
                device_instance="lab.device42",
                capability=m.reg(2),
                allow_retry=bool(m.reg(3)),
                attempt=m.reg(6),
            )
    else:
        assert m.reg(0) == p.base and m.reg(1) == name and m.reg(2) == 5
    row["steps"] = m.steps[begin:]
    return row


def support_followup(m, v, url_present, watch_accept):
    """普通返车完全配对，不在 OOB 配对流程。外部观察者结果独立输入。"""
    im = proxy227.image(v)
    cb = im.sym("14CarPlayHandler19connectionResultIAP")
    cin = im.sym("13CinemoHandler18isCarPlaySupported")
    open_iap = im.sym("13CinemoHandler15isIAPDeviceOpen")
    cinemo, iface, vtable = RAM + 0x12400, RAM + 0x12800, RAM + 0x13000
    m.put(iface, vtable)
    m.put(SP + 0x18, exit227.HANDLER)
    m.put(SP + 0x12, 42, 2)

    def record():
        assert m.reg(1) == 42
        m.uc.mem_write(m.reg(8), bytes(m.uc.mem_read(RECORD, 0x980)))

    # 外部后台管理器只提供可调用的对象；真实原生调用绑定参数。
    stubs = calls(im, cb, [(0x108, 0x150)])
    for off in (0x158, 0x178, 0x1A4, 0x1C4, 0x1E0, 0x298, 0x2B8, 0x2D4, 0x350, 0x374):
        stubs[cb + off] = iface
    for off in (0x170, 0x198, 0x1BC, 0x1D8, 0x1F4, 0x2B0, 0x2CC, 0x2E8, 0x368):
        stubs[cb + off] = None
    stubs.update({cb + 0x190: record, cb + 0x1FC: cinemo, cb + 0x2F0: cinemo})
    # 本轮只检查观察者是否启动。异步观察者本身不回调。
    m.run(
        "IAP.lookupRecordAndRequestSupport",
        cb + 0x108,
        cin,
        stubs=stubs | {cb + 0x240: None, cb + 0x24C: None},
    )
    assert m.reg(0) == cinemo and m.read(m.reg(1) + 8, 2) == 42
    cap5 = RAM + 0x5200

    def empty_str():
        dest = m.reg(0)
        m.string(dest, dest + 16, "")

    def assign_url():
        dest, src = m.reg(0), m.reg(1)
        m.string(dest, dest + 16, m._std_string(src).decode())

    def copy_url_set():
        # 提供空表或单元素 URL 表的只读副本，保留原生计数和迭代。
        dest, src = m.reg(0), m.reg(1)
        assert src == cap5 + 8
        m.uc.mem_write(dest, bytes(m.uc.mem_read(src, 32)))

    url = RAM + 0x13500
    m.string(url, url + 16, "lab-iap-url")
    m.put(cap5 + 8 + 0x10, url - 8 if url_present else 0)
    m.put(cap5 + 8 + 0x18, int(url_present))
    getters = calls(im, cin, [(0xBC, 0x104)])
    getters.update(
        {
            cin + 0x60: empty_str,
            cin + 0x6C: cap5,
            im.sym("15CapabilityState7getURLs") + 0x1C: None,
            cin + 0x7C: copy_url_set,
            cin + 0xB8: assign_url,
            cin + 0x108: lambda: int(not m._std_string(m.reg(0))),
        }
    )
    end = m.run(
        "Cinemo.supportTargetAndCap5Url", cin, cin + 0x120, cin + 0x2B0, stubs=getters
    )
    if end == cin + 0x120:
        # 外部 watch 接受已取出的 URL，异步支持结果仍待交付。
        frame = m.uc.reg_read(UC_ARM64_REG_SP)
        assert m._std_string(frame + 0x78) == b"lab-iap-url"
        m.run(
            "Cinemo.acceptWatchResult",
            cin + 0x1EC,
            cin + 0x1F8,
            stubs={cin + 0x1EC: int(watch_accept)},
        )
    m.run("Cinemo.readSupportQueryResult", cin + 0x2C0, cin + 0x2C8)
    watch = m.reg(1)
    assert watch == int(url_present and watch_accept)
    m.uc.reg_write(UC_ARM64_REG_SP, SP)
    m.reg(0, watch)
    stubs.update(calls(im, cb, [(0x270, 0x290), (0x324, 0x344)]))
    m.run("IAP.testOpenTarget", cb + 0x268, open_iap, stubs=stubs)
    assert m.reg(0) == cinemo and m.reg(1) == 42
    # 设备尚未在 Cinemo 的蓝牙 iAP 打开表内。
    table = cinemo + 0x78
    m.put(table, table + 0x30)
    m.put(table + 8, 1)
    m.put(table + 0x30, 0)
    m.run(
        "Cinemo.lookupOpenIAP",
        open_iap,
        open_iap + 0x1E4,
        stubs=calls(im, open_iap, [(0x34, 0xB8)]),
    )
    opened = m.reg(0)
    assert opened == 0
    m.uc.reg_write(UC_ARM64_REG_SP, SP)
    m.reg(0, opened)
    pc = m.run(
        "IAP.ordinaryReturnAfterCinemo",
        cb + 0x31C,
        cb + 0x590,
        cb + 0x6BC,
        cb + 0x5AC,
        stubs=stubs | {cb + 0x378: 0, cb + 0x3C8: None},
    )
    if watch:
        assert pc in (cb + 0x6BC, cb + 0x5AC)
        return {"watch_accepted": True, "iap_open": False, "outcome": "continue-watch"}
    assert pc == cb + 0x590 and m.reg(1) == 2 and m.reg(2) == 42
    # 本层自行以 2 递归。跑到 disableDevice，再复用 227 的相同固件失败收尾。
    m.run("IAP.recursiveError2", pc, cb)
    m.run("IAP.recursiveEnter", cb, cb + 0xE4, stubs=calls(im, cb, [(0x34, 0xE4)]))
    m.run("IAP.recursiveClassify", cb + 0xE4, cb + 0x6E8)
    m.run("IAP.recursiveDisable", cb + 0x730, im.sym("14CarPlayHandler13disableDevice"))
    assert m.reg(0) == exit227.HANDLER and m.reg(1) == 42 and m.reg(2) == 0
    m.uc.reg_write(UC_ARM64_REG_SP, SP)
    return {
        "watch_accepted": False,
        "iap_open": False,
        "outcome": "recursive-disable",
        "recursive_code": 2,
    }


def finish_disable(m, v):
    """从递归分支已调用的 disableDevice 开始，连接回 227 的序列器收尾。"""
    im = proxy227.image(v)
    disable = im.sym("14CarPlayHandler13disableDevice")
    lookup = im.sym("16GlobalDeviceList13getRecordById")
    m.put(SP + 8, m.reg(0))
    m.put(SP + 6, m.reg(1), 2)
    m.run("disableDevice.lookupCapturedId", disable + 0x68, lookup)
    assert m.reg(1) == 42
    m.bind_record(SP + 0x98)
    site = disable + 0x13C
    cap_logger = m.address(0x1123B68, 0x10F8300)
    m.run(
        "disableDevice.noLiveCap5",
        site,
        disable + 0x2DC,
        stubs={site + 8: m.cap_lookup, cap_logger: None},
    )
    for site, stack_field, match, mismatch in (
        (0x37C, 0x78, False, 0x494),
        (0x4D4, 0xA88, True, 0x934),
    ):
        pc = exit227.global_state(
            m,
            disable + site,
            stack_field,
            "CarPlayConnection",
            disable + site + 0x38,
            disable + mismatch,
        )
        assert (pc == disable + site + 0x38) == match
    # Macho 调度边界同 227。固件进入 CarPlayConnection 的退场函数。
    m.put(exit227.STATE + 0x40, m.address(0x1D7F338, 0x1D333F8) + 16)
    m.reg(0, exit227.STATE + 0x40)
    m.run(
        "disableDevice.exitCarPlayState",
        disable + 0x570,
        m.address(0x1372DB8, 0x133D760),
    )
    m.run(
        "disableDevice.noConnectedRole2",
        disable + 0x598,
        disable + 0x8CC,
        stubs={disable + 0x5B8: None},
    )
    m.run(
        "disableDevice.invokeSequencer",
        disable + 0x914,
        m.address(0x11AAA3C, 0x117F51C),
    )
    assert m.reg(0) == SEQUENCER and m.reg(1) == 2
    m.uc.reg_write(UC_ARM64_REG_SP, SP)
    return exit227._cb_connecting(m, False, {})


def visit(
    v,
    phone,
    ready,
    status,
    *,
    click_first=False,
    budget=0,
    url=False,
    watch=False,
    obsolete=False,
):
    dm = _Machine(DEFAULT_ROOT, v)
    record = teardown(dm, DEFAULT_ROOT, v, "clean")["initial"]

    def request(trigger):
        answer = attempt(dm, trigger, record)
        return dict(
            outcome=answer["outcome"],
            dial=answer["dial_requested"],
            active_id=dm.read(SEQUENCER + 0xCA, 2),
        )

    auto = request("auto")
    assert auto["dial"] and auto["active_id"] == 42
    saved = exit227.capture(dm)["callback"]
    p = Pending(v)
    p.seed(77)
    clicks = []
    if click_first:
        clicks.append(request("list"))
    row = callback(p, v, 76 if obsolete else 77, status, 0, budget=budget)
    command = row.get("command_result")
    upper = {}
    if command is not None:
        step = len(dm.steps)
        event = exit227.apply(
            dm, "iap-result", source="backend", result=command, callback=saved
        )
        assert event["outcome"] == "iap-ok-support-query"
        upper.update(support_followup(dm, v, url, watch))
        if upper["outcome"] == "recursive-disable":
            upper["sequencer_outcome"] = finish_disable(dm, v)
        upper["steps"] = dm.steps[step:]
    after = dm.read(SEQUENCER + 0xCA, 2)
    if not click_first:
        clicks.append(request("list"))
    new = bool(clicks[-1]["dial"]) if not click_first else False
    if new:
        p.seed(78)
    late = callback(p, v, 77, 0, 0) if not obsolete else None
    expected_release = not any((budget, url and watch, obsolete))
    assert after == (0 if expected_release else 42)
    assert clicks[0]["dial"] == bool(expected_release and not click_first)
    if late:
        assert not late["accepted"] and late["remaining"] == int(new)
    clicks[0]["phone"] = phone_receipt(v, ready if clicks[0]["dial"] else None, phone)
    return dict(
        auto=auto,
        click_before_callback=click_first,
        command=row,
        upper=upper,
        after_callback=after,
        first_list=clicks[0],
        late_success=late,
        active_after_late=dm.read(SEQUENCER + 0xCA, 2),
    )


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument(
        "--status",
        type=int,
        choices=(2, 3, 4),
        default=4,
        help="连续返车用例采用的传输状态；所有非成功值另设对照",
    )
    args = cli.parse_args()
    output = {}
    with production_phone(LAB.parent / "HyperCarBridge-145A", check_samples=False) as (
        phone,
        manifest,
    ):
        for version in DIGESTS:
            cases = []
            for tag, status, error, opts, branch in (
                ("non-success-status-2", 2, 0, {}, "converted-reply"),
                ("non-success-status-3", 3, 0, {}, "converted-reply"),
                ("non-success-status-4", 4, 0, {}, "converted-reply"),
                ("status-4-nondefault-error", 4, 13, {}, "converted-reply"),
                (
                    "deadline-retry",
                    args.status,
                    0,
                    {"budget": 1, "fire": True},
                    "schedule-retry",
                ),
                (
                    "retry-disallowed",
                    args.status,
                    0,
                    {"budget": 1, "allow": False},
                    "converted-reply",
                ),
                (
                    "retry-exhausted",
                    args.status,
                    0,
                    {"budget": 1, "previous": 1},
                    "converted-reply",
                ),
                ("delivered-ok", 0, 0, {}, "check-requirements"),
                ("delivered-in-progress", 0, 2, {}, "save-in-progress"),
                ("delivered-error", 0, 13, {}, "converted-reply"),
            ):
                pending = Pending(version)
                pending.seed(77)
                row = callback(pending, version, 77, status, error, **opts)
                assert row["branch"] == branch, row
                if branch == "converted-reply":
                    assert (row["command_result"] == 0) == (error == 0)
                cases.append(dict(case=tag, **row))
            ready = carrier227.run(DEFAULT_ROOT, version, "ready")
            visits = {
                name: visit(version, phone, ready, args.status, **opts)
                for name, opts in (
                    ("click-before-deadline", {"click_first": True}),
                    ("click-after-deadline", {}),
                    ("retry-scheduled", {"budget": 1}),
                    ("obsolete-id", {"obsolete": True}),
                    ("watch-refused", {"url": True}),
                    ("watch-accepted", {"url": True, "watch": True}),
                )
            }
            output[version] = dict(
                firmware_sha256=DIGESTS[version],
                callback_cases=cases,
                visits=visits,
                input_status=args.status,
                input_error=0,
                phone_classes=manifest["class_sha256"],
                bounds=[
                    "上层参数直接从 CommonAPI 回调 ABI 输入。传输何时投递、实车事务号和配置另行取证。",
                    "合成配对记录设备号 42、无其他待办、BtConnecting、CarPlayConnection、能力 5 未通，服务代理已经就绪。",
                    "完全配对、非 OOB；Cinemo 的 URL 记录和外部 startWatch 是否受理由用例给入。未交付观察者的异步结果。",
                    "重试变体额度 0/1，间隔夹具 250 毫秒。单独投递已创建的定时任务，看它进入同实例、能力5的 CAPIWrapper.connect，不推进该次重拨的 IPC。",
                    "上层实际输出的结果在独立序列器 VM 投入已保存的本轮闭包；旧命令和下一轮新命令的待办条目由夹具登记。",
                    "首点已拨号时提供可用 SDP/RFCOMM 和本地 APP 类，记录邀请收据。该阳性对照不证明实车能够连接。",
                ],
            )
    dest = LAB / "out/229/cupper.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(
        json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"每固件 {len(cases)} 项命令和 {len(visits)} 项连续返车用例，状态 {args.status}；{dest}"
    )


if __name__ == "__main__":
    main()
