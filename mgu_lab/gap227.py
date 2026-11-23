"""将 GAP ServiceConnect 回执解码成 Genivi 原始请求号并交给相同请求的函数。"""

from .firmware import DEFAULT_ROOT
from .route225 import BASE, STACK, STOP, Route, genivi


def decode(version, error, child=301, current=301, *, marked=False, fields=None):
    image = genivi(DEFAULT_ROOT, version)
    vm = Route(
        image,
        version == "007_022_010",
        fields
        or {
            "error": error,
            "address": "02:00:00:00:00:2A",
            "service": "00000000-DECA-FADE-DECA-DEAFDECACAFE",
        },
    )
    decoder, queue, packet, node, ctx, ref, request, fn, handler, module = (
        BASE + 0x1000 * i for i in range(1, 11)
    )
    original = 1911
    vm.put(decoder + 8, queue)
    vm.put(packet + 8, child, 4)
    vm.put(queue, node)
    vm.put(node, queue)
    vm.put(node + 16, ctx)
    vm.put(ctx, fn)
    vm.put(ctx + 8, request)
    vm.put(ctx + 16, ref)
    vm.put(ref, ctx + 16)
    vm.put(ref + 16, current, 4)
    vm.put(request + 16, original, 4)
    rtti = image.sym("_ZTI29CGeniviServiceProxyReqDataSem")
    vm.put(request, request + 0x400)
    vm.put(request + 0x400 - 8, rtti)
    vm.put(fn + 16, BASE + 0x19010)
    vm.hooks[BASE + 0x19010] = lambda: 0
    vm.put(fn + 24, STOP)
    vm.put(handler + 0x38, 1, 1)
    vm.put(STACK + 0x18, module)
    vm.put(module + 0x30, BASE + 0xB000)
    vm.put(module + 0x128, BASE + 0xC000)
    vm.hooks[image.sym("StarRec_PAL_strcmp")] = lambda: vm.cmp(
        vm.cstr(vm.r(0)), vm.cstr(vm.r(1))
    )
    d = image.sym("18CBtStackGcfDecoder36decodeGcfResp_BSS_GAP_ServiceConnect")
    call = d + 0x100
    bl = int.from_bytes(image.data(call, 4), "little")
    assert bl >> 26 == 37
    vm.hooks[call + 4 * (((bl & 0x3FFFFFF) ^ 0x2000000) - 0x2000000)] = vm.construct
    vm.set(0, decoder)
    vm.set(1, packet)
    vm.run(d, {STOP})
    decoded = vm.r(0)
    got = vm.read(decoded + 0x10, 4)
    if got != (original if child == current else 0):
        raise ValueError("GAP 应答未从下游请求号关联至预期的原始请求")
    loop = image.sym(
        "_ZN26CBtServiceCoreEventHandler24reqProcessWicomeMessagesEP14CBtStackModule"
    )
    vm.set(19, decoded)
    vm.set(vm.p(21, 20), queue)
    vm.set(28, handler)
    vm.set(
        vm.p(23, 22), image.sym("_ZTI37CBtServiceDataRxServiceConnectionInfo") & ~4095
    )
    vm.set(0, decoded)
    statics, device, service, table = (BASE + i * 0x1000 for i in (13, 14, 15, 16))
    vm.put(STACK + vm.p(0x30, 0x28), statics)
    vm.put(STACK + vm.p(0x28, 0x20), statics + 0x10)
    vm.put(STACK + vm.p(0x38, 0x30), statics + 0x20)
    vm.put(statics + 8, 1)
    vm.put(device, table)
    vm.put(service, table)
    # 真正初始化设备对象的字段，并执行 Service::Connect 提交普通服务请求前的置位。
    ctor = image.sym("_ZN15CDeviceStubImplC2ENSt7")
    vm.set(19, device)
    vm.run(ctor + 0x2CC, {ctor + 0x2D0})
    origin = image.sym("16CServiceStubImpl7ConnectESt8") + 0xA60
    vm.set(28, device)
    vm.run(origin, {origin + 0xC})
    if (vm.read(device + 0x24C, 4), vm.read(device + 0x254, 4)) != (1, 0):
        raise ValueError("正常请求置位与新设备构造的初值不符")
    if marked:
        vm.put(device + 0x254, 1, 4)  # 已有记录带有非零值的单变量对照。
    vm.set(19, decoded)
    vm.set(28, handler)
    vm.set(0, decoded)
    vm.put(table + 0xB8, BASE + 0x19000)
    vm.put(table + 0x2B0, BASE + 0x19008)
    statuses = []

    def status():
        statuses.append(vm.sval(vm.r(1)).decode())
        return 0

    vm.hooks[BASE + 0x19000] = status
    vm.hooks[BASE + 0x19008] = lambda: 0

    def object_lookup(ptr):
        vm.put(vm.r(8), ptr)
        vm.put(vm.r(8) + 8, 0)
        return ptr

    vm.hooks[image.sym("17CBtStackDeviceMgr9getDeviceER")] = lambda: object_lookup(
        device
    )
    vm.hooks[image.sym("15CDeviceStubImpl9getSvcObj")] = lambda: object_lookup(service)
    # 选到对应的 GAP 命令回复后，从已出队消息进入正常派发。
    start = loop + 0xA4
    no_match = loop + 0x134
    retire = int(
        image.calls(
            "_ZN26CBtServiceCoreEventHandler24reqProcessWicomeMessagesEP14CBtStackModule",
            "_ZN20CBtStackContextQueue5eraseEP31CBtServicePendingRequestContext",
        )[0],
        16,
    )
    vm.run(start, {no_match, retire, STOP})
    result = vm.read(vm.r(1) + 8, 1) if vm.end == STOP else None
    return {
        "gap_error": error,
        "original_request": got,
        "child": child,
        "callback_error": result,
        "decoder_status": vm.read(decoded + 0x20, 4),
        "decoding": hex(d),
        "dispatch": hex(start),
        "service_status_writes": statuses,
        "constructor_zero": hex(ctor + 0x2CC),
        "request_mark": hex(origin + 8),
        "before_0254": marked,
        "after_0254": vm.read(device + 0x254, 4),
        "end": "callback"
        if result is not None
        else "retire"
        if vm.end == retire
        else "unmatched",
    }
