"""自动重连中 LAST_CONNECTED 对单个候选的处理，边界止于设备记录查找。"""

from .firmware import DEVICE_ID, RAM, SP, _Machine


def select_target(firmware_root, version, *, candidate_id=DEVICE_ID, last_id=DEVICE_ID,
                  phase=1, carplay_role=True, reconnect_allowed=True):
    """向固件提供已生成的候选，观察是否把其 ID 传给 getRecordById。"""
    if not all(isinstance(value, int) and 0 <= value <= 65535 for value in (candidate_id, last_id)):
        raise ValueError("设备号必须为 16 位无符号整数")
    if not isinstance(phase, int) or not 0 <= phase <= 0xFFFFFFFF:
        raise ValueError("阶段必须为 32 位无符号整数")

    vm = _Machine(firmware_root, version)
    p = vm.address
    handler, device_list = RAM + 0x9000, RAM + 0xA000
    vm.put(SP + 0x18, handler)
    vm.put(handler + 0x58, candidate_id, 2)
    vm.put(handler + 0x12C, phase, 4)
    vm.put(device_list + 0x1C, last_id, 2)

    # 原 getter 包括 16 位字段读取、返回，调用者将其写入自己的栈帧。
    call_get = p(0x13F9760, 0x13C3224)
    vm.reg(0, device_list)
    vm.run("reconnectSequence.getLastCarplayActiveID", call_get, call_get + 12,
           stubs={p(0x1132458, 0x1106BF0): None})  # getter 内的诊断日志
    read_last_id = vm.read(SP + 0x36, 2)

    # 栈上的 bool 对应前面 find(role2) != end 的结果。候选生成与 STL 容器由台架提供。
    vm.put(SP + 0x31, int(carplay_role), 1)
    guard = p(0x13F97C4, 0x13C3288)
    reject = guard + 0x3C
    check_candidate = guard + 0xEC
    branch = vm.run("reconnectSequence.lastCarPlayFilter", guard, reject, check_candidate)
    report = {
        "component": "devicemanager", "elf_sha256": vm.digest, "read_last_id": read_last_id,
        "inputs": {"candidate_id": candidate_id, "last_id": last_id, "phase": phase,
                   "role2_in_candidate_set": carplay_role, "isReconnectionAllowed_reply": reconnect_allowed},
        "scope": "输入已经形成的一个候选；观察当前候选的原机 ID 过滤和记录查询参数。"
                 "台架提供角色集合查询结果、系统重连资格答复和设备列表对象。",
        "steps": vm.steps, "selected_id": None, "carplay_target": False,
    }
    if branch == reject:
        # 略过拒绝诊断与将旧候选加入已检查集合的 STL 操作，继续到真实 nextDevice 入口。
        next_call = p(0x13F9894, 0x13C3358)
        vm.run("reconnectSequence.nextDevice", next_call - 0x1C, p(0x13FC76C, 0x13C6230))
        report["decision"] = "next_device"
        return report

    checked = False

    def allowed_reply():
        nonlocal checked
        checked = True
        return int(reconnect_allowed)

    stop = p(0x13FA7A0, 0x13C4264)
    branch = vm.run("reconnectSequence.checkCandidate", check_candidate, check_candidate + 0x38,
                    stop, stubs={check_candidate + 0x14: allowed_reply})
    if branch == stop:
        report["decision"] = "reconnection_denied" if checked else "no_candidate"
        return report

    # 略过打印候选、STL 记账和取全局设备列表的虚调用，把同一列表放回 X0；
    # 该片段读取 ID、构造参数并执行真正的 BL，在 getRecordById 入口读 W1。
    vm.reg(0, device_list)
    lookup_args = p(0x13F99C4, 0x13C3488)
    vm.run("reconnectSequence.getRecordById", lookup_args, p(0x11241A0, 0x10F8938))
    report.update(decision="record_lookup", selected_id=vm.reg(1), carplay_target=bool(carplay_role))
    return report
