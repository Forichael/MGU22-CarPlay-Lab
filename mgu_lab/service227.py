"""在 Genivi 的 Service::Connect 方法内执行实际的拨号前检查与即时错误回调。"""

from .firmware import DEFAULT_ROOT
from .route225 import BASE, STOP, Route, genivi


def evaluate(
    version,
    *,
    discovery=False,
    presence=False,
    paired=True,
    status="disconnected",
    disconnecting=False,
    known=True,
):
    image = genivi(DEFAULT_ROOT, version)
    vm = Route(image, version == "007_022_010", {})
    module, adapter, device, service, callback = [
        BASE + i * 0x1000 for i in range(1, 6)
    ]
    table = BASE + 0x6000
    entry = image.sym("16CServiceStubImpl7ConnectESt8")
    vm.hooks[image.sym("14CBtStackModule11getInstanceEv")] = lambda: module
    vm.put(module + 0x128, adapter)
    vm.put(module + 0x30, BASE + 0x9000)
    vm.put(adapter, table)
    vm.put(adapter + 0xB4, int(discovery), 1)
    vm.put(adapter + 0x1A8, int(presence), 1)
    vm.put(device + 0xA0, int(paired), 1)
    vm.put(device + 0x364, int(disconnecting), 4)
    vm.put(device, table)
    vm.put(service, table)
    vm.string(service + 0x58, status.encode())
    vm.string(service + 0xC8, b"00000000-DECA-FADE-DECA-DEAFDECACAFE")
    # GCC 的默认属性访问器快路径。地址由两份 SWFL 的装载映像独立确定。
    for slot, address in [
        (0x278, (0x52E60, 0x52C60)),
        (0xC0, (0xF7200, 0xF6540)),
        (0x190, (0x52BC0, 0x529C0)),
        (0x298, (0x755C0, 0x753C0)),
        (0xB0, (0x532C0, 0x530C0)),
    ]:
        vm.put(table + slot, vm.p(*address))
    vm.put(callback + 0x10, 1)
    vm.put(callback + 0x18, STOP)
    vm.set(22, callback)
    vm.set(19, module)
    vm.set(20, service)
    vm.set(27, service + 0xC8)
    vm.set(0, adapter)

    def find_device():
        vm.put(vm.r(8), device if known else 0)
        vm.put(vm.r(8) + 8, 0)
        return 0

    vm.hooks[image.sym("17CBtStackDeviceMgr18getDeviceByObjPath")] = find_device
    # 从已取到适配器的 discovery 属性起，跑至真正调用错误函数，
    # 或到普通服务的待办创建入口。后者尚未提交到蓝牙控制器。
    ordinary = entry + 0x7A8
    vm.run(entry + 0xE8, {ordinary, STOP})
    code = vm.read(vm.r(1) + 8, 1) if vm.end == STOP else None
    return {
        "stage": "service_error_callback"
        if code is not None
        else "past_service_checks",
        "error": code,
        "pc": hex(entry + 0x1C8 if code is not None else ordinary),
    }


def cases(version):
    settings = {
        "clear": ({}, None),
        "discovery": ({"discovery": True}, 13),
        "presence": ({"presence": True}, 12),
        "unpaired": ({"paired": False}, 13),
        "unknown": ({"known": False}, 13),
        "closing_device": ({"disconnecting": True}, 14),
        "connecting": ({"status": "connecting"}, 2),
        "connected": ({"status": "connected"}, 6),
        "disconnecting": ({"status": "disconnecting"}, 14),
    }
    result = {}
    for name, (params, expected) in settings.items():
        row = evaluate(version, **params)
        if row["error"] != expected:
            raise ValueError((version, name, row))
        result[name] = row
    return result
