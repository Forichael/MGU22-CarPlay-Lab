"""返车后新链路的申请与完成分开；调用固件自己登记的异步回调。"""

from unicorn.arm64_const import UC_ARM64_REG_LR

from .bluetooth import BluetoothPeer
from .btservice import _Bss, _iap_uuid
from .control import PHONE_BT_KEY, exercise_control


def carrier(root, version, completion):
    if completion not in {"no_request", "pending", "failed", "ready"}:
        raise ValueError(completion)
    b = _Bss(root, version, 1, False)
    result = {"completion": completion, "data_link_requests": [], "callback": None,
              "cafe_request_hex": None, "rfcomm_channel": None, "trace": b.trace}
    if completion == "no_request":
        return result
    registered = []

    def on_register():
        registered.append((b.reg(0), b.reg(1)))
        return 0

    record = b.FRAME + 0x2800
    b.put(record + 0x18, 0x20, 1)
    b.put(b.REMOTE + 0x3A, 0, 1)
    b.put(b.REMOTE + 0x2BE, 0, 1)

    def create_link():
        addr = bytes(b.uc.mem_read(b.reg(1), 6))
        result["data_link_requests"].append({"address_bytes": addr.hex(),
                                            "native_caller": hex(b.uc.reg_read(UC_ARM64_REG_LR) - 4)})
        b.put(b.reg(3), b.REMOTE)
        return 2  # 控制器异步受理，等待单独的完成事件

    def find_record():
        b.uc.mem_write(record + 0x12, bytes(b.uc.mem_read(b.reg(0), 6)))
        return record

    del b.platform[b.symbol["CMGR_CreateDataLink"]]
    b.platform.update({b.symbol["CMGR_RegisterHandler"]: on_register,
                       b.symbol["IsNodeOnList"]: lambda: int(b.reg(1) == registered[0][0]),
                       b.symbol["DS_FindDeviceEx"]: find_record,
                       b.symbol["ME_CreateLink"]: create_link,
                       b.symbol["CMGR_GetRemoteDevice"]: lambda: b.REMOTE})
    for name in ("CmgrCreateDataLinkEx.part.0", "ConnMgrIsLinkUp", "ME_CreateLink"):
        b.watch[b.symbol[name]] = name
    _, service, _ = _iap_uuid(root, version)
    b.connect_worker(service)
    if len(registered) != 1 or len(result["data_link_requests"]) != 1 or b.request:
        raise RuntimeError(f"异步拨号未到预期边界 {registered} {result}")
    handle, callback = registered[0]
    if completion == "pending":
        return result
    status = 0 if completion == "ready" else 1
    if completion == "ready":
        b.put(b.REMOTE + 0x3A, 3, 1)
        b.put(b.REMOTE + 0x2BE, 2, 1)  # 固定阳性条件，提供已就绪的 SDP 通道
    result["callback"] = {"pc": hex(callback), "event": 1, "status": status}
    b.symbol["registered_link_callback"] = callback
    b.invoke("registered_link_callback", handle, 1, status)
    if b.request:
        result["cafe_request_hex"] = b.request.hex()
        reply = BluetoothPeer(25).answer(b.request)
        b.uc.mem_write(b.FRAME, reply)
        b.invoke("SdpClientProcessResp", b.REMOTE, len(reply), b.FRAME)
        result["rfcomm_channel"] = b.channel
    return result


def invitation(root, version, bt, phone, *, independent_wifi_request=False):
    iap = phone.bluetooth(True) if bt["rfcomm_channel"] is not None else None
    port = phone.open()
    try:
        establish = independent_wifi_request or bool(iap and iap["wifi_credentials_received"])
        control = exercise_control(root, version, dial_requested=establish,
                                   phone_port=port, target_bt_key=PHONE_BT_KEY)
    finally:
        receipt = phone.finish()
    if receipt["invitation_callbacks"] != int(control["invitation_accepted"]):
        raise RuntimeError("手机邀请回调与 HTTP 结果不符")
    return {"iap2": iap, "http_attempts": len(control["attempts"]), "http_status": control["http_status"],
            "invitation_callbacks": receipt["invitation_callbacks"]}
