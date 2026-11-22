"""对两版 Cinemo 的正常 RTSP TEARDOWN 路径分别观察流清理和会话引用。"""
import plistlib
import struct
from hashlib import sha256
from io import BytesIO

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm64_const as arm

from .control import PROFILES
from .firmware import DEFAULT_ROOT


def load_sdk(version):
    elf_bytes = (DEFAULT_ROOT / version / "elf/libNmeCarPlay.so").read_bytes()
    if sha256(elf_bytes).hexdigest() != PROFILES[version][0]:
        raise ValueError("Cinemo ELF 摘要不匹配")
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for segment in ELFFile(BytesIO(elf_bytes)).iter_segments():
        if segment["p_type"] == "PT_LOAD":
            address = segment["p_vaddr"]
            page = address & ~4095
            end = (address + segment["p_memsz"] + 4095) & ~4095
            cpu.mem_map(page, end - page)
            cpu.mem_write(address, segment.data())
    cpu.mem_map(0x400000, 0x20000)
    return cpu


def disable_command(version, has_id):
    """从命令匹配执行到已安装的平台委托；只验证此层的实际参数。"""
    cpu = load_sdk(version)
    old = version == "006_012_003"
    start = 0xa29dc if old else 0xa2abc
    invalid = 0xa2d78 if old else 0xa2e58
    command, params, ctx, delegate, table, value, converted, sink = range(0x402000, 0x402800, 0x100)
    def put(addr, x):
        cpu.mem_write(addr, struct.pack("<Q", x))
    for addr, x in ((ctx + 0x20, delegate), (delegate, table), (table + 0x38, sink)):
        put(addr, x)
    for idx, x in ((20, command), (21, params), (22, ctx)):
        cpu.reg_write(getattr(arm, f"UC_ARM64_REG_X{idx}"), x)
    args = []
    def step(uc, pc, size, data):
        x0 = uc.reg_read(arm.UC_ARM64_REG_X0)
        x1 = uc.reg_read(arm.UC_ARM64_REG_X1)
        if pc in (sink, invalid):
            args.append((pc, x0, x1))
            uc.emu_stop()
            return
        if pc == 0x64b00:
            assert x0 == command and bytes(uc.mem_read(x1 + 8, 17)) == b"disableBluetooth\0"
            result = 1
        elif pc == 0x659f0:
            assert x0 == params and bytes(uc.mem_read(x1 + 8, 9)) == b"deviceID\0"
            result = value if has_id else 0
        else:
            assert x0 == value
            result = converted
        uc.reg_write(arm.UC_ARM64_REG_X0, result)
        uc.reg_write(arm.UC_ARM64_REG_PC, uc.reg_read(arm.UC_ARM64_REG_LR))
    for pc in (sink, invalid, 0x64b00, 0x659f0, 0x71ee0 if old else 0x71f88):
        cpu.hook_add(UC_HOOK_CODE, step, begin=pc, end=pc)
    cpu.emu_start(start, 0, count=90)
    if len(args) != 1 or (has_id and args != [(sink, delegate, converted)]) or (not has_id and args[0][0] != invalid):
        raise AssertionError((version, has_id, args))
    return {"delegate_called_with_device_id": has_id, "command_dispatch": hex(start)}


def inspect(version, body):
    fields = plistlib.loads(body) if body else None
    streams = fields.get("streams") if fields is not None else None
    old = version == "006_012_003"
    inner_delta, outer_delta = (0xe0, 0x100) if old else (0, 0)
    cpu = load_sdk(version)
    base = 0x400000
    stack, owner, session, dictionary, array, elements = [base + i * 0x1000 for i in range(1, 7)]
    flag = stack + 0x90
    cpu.reg_write(arm.UC_ARM64_REG_SP, stack)
    def reg(i):
        return getattr(arm, f"UC_ARM64_REG_X{i}")
    def setreg(i, value):
        cpu.reg_write(reg(i), value)
    def getreg(i):
        return cpu.reg_read(reg(i))
    def put(addr, value):
        cpu.mem_write(addr, struct.pack("<Q", value))
    def literal(addr):
        return bytes(cpu.mem_read(addr + 8, 48)).split(b"\0")[0].decode("ascii")
    def branch_target(site):
        opcode = int.from_bytes(cpu.mem_read(site, 4), "little")
        if opcode >> 26 != 0b100101:
            raise ValueError(f"不是 BL {site:#x}")
        distance = ((opcode & 0x3ffffff) ^ 0x2000000) - 0x2000000
        return site + 4 * distance
    def function(site, fn):
        target = branch_target(site)
        def invoke(uc, address, size, data):
            setreg(0, fn())
            uc.reg_write(arm.UC_ARM64_REG_PC, uc.reg_read(arm.UC_ARM64_REG_LR))
        cpu.hook_add(UC_HOOK_CODE, invoke, begin=target, end=target)
    def execute(start, stops):
        reached = []
        def stop(uc, address, size, data):
            reached.append(address)
            uc.emu_stop()
        hooks = [cpu.hook_add(UC_HOOK_CODE, stop, begin=pc, end=pc) for pc in stops]
        try:
            cpu.emu_start(start, 0, count=700)
        finally:
            for hook in hooks:
                cpu.hook_del(hook)
        if len(reached) != 1:
            raise ValueError(f"未到指定出口 {start:#x}: {reached}")
        return reached[0]
    types, releases = [], []
    def get_array():
        if getreg(0) != dictionary or literal(getreg(1)) != "streams":
            raise ValueError("固件读取的属性有变")
        return array if streams is not None else 0
    def item():
        if getreg(0) != array or getreg(1) >= len(streams):
            raise ValueError("流描述符越界")
        return elements + getreg(1) * 0x40
    def integer():
        key = literal(getreg(1))
        if key == "type":
            value = streams[(getreg(0) - elements) // 0x40][key]
            types.append(value)
            return value
        return 0
    def release():
        releases.append(getreg(0))
        return 0
    def inn(pc):
        return pc - inner_delta
    def out(pc):
        return pc - outer_delta
    if branch_target(out(0xd38c0)) != inn(0x8d950):
        raise ValueError("RTSP 与会话接收入口不匹配")
    functions = {0x8d9c8: lambda: 0, 0x8d9d0: lambda: 1, 0x8d9e4: get_array,
                 0x8d9f0: lambda: len(streams), 0x8da44: lambda: 2, 0x8da58: item,
                 0x8da70: integer, 0x8daa4: lambda: 0, 0x8dab0: lambda: 0,
                 0x8dbc0: lambda: 0, 0x8ddd4: lambda: 0}
    for site, fn in functions.items():
        function(inn(site), fn)
    function(out(0xd3968), release)
    put(stack + 8, flag)
    cpu.mem_write(flag, b"\xff")
    put(owner + 0x10, session)
    setreg(19, dictionary if fields is not None else 0)
    setreg(21, session)
    setreg(22, 0x169000)
    cpu.mem_write(0x169820, struct.pack("<I", 100))
    full_path = inn(0x8dabc)
    flag_writer = inn(0x8db4c)
    boundary = execute(inn(0x8d9a8), [full_path, flag_writer])
    # 完整清理的媒体和系统副作用在本实验范围外；回到共同的实际返回标志写入指令。
    execute(flag_writer, [inn(0x8db60)])
    setreg(19, dictionary if fields is not None else 0)
    setreg(20, owner)
    execute(out(0xd38c4), [out(0xd3970), out(0xd3334)])
    cleared = int.from_bytes(cpu.mem_read(owner + 0x10, 8), "little") == 0
    if (boundary == full_path) != cleared or (session in releases) != cleared:
        raise ValueError("内外两层收尾判断不一致")
    return {"stream_types_read": types, "cleared_receiver_session_ref": cleared,
            "completion_flag": int(cpu.mem_read(flag, 1)[0]),
            "native_branch": hex(boundary), "rtsp_dispatch_call": hex(out(0xd38c0))}


def cases(version):
    screen = {"type": 110, "uuid": "d0408860-2015-4000-8000-000000000042"}
    options = {"screen": {"streams": [screen]}, "screen_audio": {"streams": [screen, {"type": 100}]},
               "empty_streams": {"streams": []}, "empty_dict": {}, "no_body": None}
    result = {}
    for name, fields in options.items():
        body = b"" if fields is None else plistlib.dumps(fields, fmt=plistlib.FMT_BINARY)
        row = inspect(version, body)
        full = name in {"empty_streams", "empty_dict", "no_body"}
        if row["cleared_receiver_session_ref"] != full or row["stream_types_read"] != [
                s["type"] for s in (fields or {}).get("streams", [])]:
            raise AssertionError((version, name, row))
        result[name] = row
    return result
