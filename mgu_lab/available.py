"""执行 carplay::AvailableDevices::findByBtMac 的桶遍历、匹配和返回数据的基本块。"""
import hashlib
import io
import struct
from functools import lru_cache
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm64_const as reg

VERSIONS = {
    # 分别为桶遍历入口、桶查找出口、Qt 等号、取出两个结果的入口/出口、Qt 赋值。
    "007_022_010": ("40e6fa6e09222add968aa4f6743033c14adb12afaf1501ec20a7a339ad1fec1a",
                    0x3c739c, 0x3c734c, 0x7f350, 0x3c6ba4, 0x3c6bd0, 0x7e550),
    "006_012_003": ("1653e6f3efc64f27176fcb4a3baf23c0817edc49a54fe8dd936b2ba8dffe3d28",
                    0x3c647c, 0x3c642c, 0x7ee30, 0x3c5c84, 0x3c5cb0, 0x7e020),
}

SEND_RESULT = {
    "007_022_010": (0x3cbc28, 0x3cbc7c, 0x3cbc38, 0x3cbd00, 0x3cbd18, 0x3cbdbc, 0x3cbdd4),
    "006_012_003": (0x3cad08, 0x3cad5c, 0x3cad18, 0x3cade0, 0x3cadf8, 0x3cae9c, 0x3caeb4),
}


@lru_cache(maxsize=4)
def _pages(path, digest, addresses, modified_ns):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("carplay SHA-256 不符")
    segments = list(ELFFile(io.BytesIO(raw)).iter_segments(type="PT_LOAD"))
    pages = {}
    for address in addresses:
        page = address & ~4095
        seg = next(s for s in segments if s["p_vaddr"] <= address < s["p_vaddr"] + s["p_filesz"])
        start = seg["p_offset"] + page - seg["p_vaddr"]
        pages[page] = raw[start:start + 4096]
    return pages


def send_result(root, version, callback_success):
    """ConnectivityFsm::onSendConnectResult。成功与否是 IPC 输入，不由 TCP 自动推导。"""
    guard, failed, sent, clear, cleared, timer, schedule = SEND_RESULT[version]
    path = Path(root) / version / "elf/carplay"
    digest = VERSIONS[version][0]
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for page, data in _pages(path, digest, (guard, timer), path.stat().st_mtime_ns).items():
        cpu.mem_map(page, 4096)
        cpu.mem_write(page, data)
    base = 0x3000000
    cpu.mem_map(base, 0x3000)
    cpu.reg_write(reg.UC_ARM64_REG_SP, base + 0x1000)
    cpu.reg_write(reg.UC_ARM64_REG_W21, int(callback_success))
    cpu.emu_start(guard, guard + 4, count=1)
    pc = cpu.reg_read(reg.UC_ARM64_REG_PC)
    if pc == guard + 4:
        cpu.emu_start(pc, sent, count=5)
        if cpu.reg_read(reg.UC_ARM64_REG_PC) != sent:
            raise RuntimeError("未到达 ConnectionRequestSent 调用")
        return {"callback_input": True, "retry_delay_ms": None, "selection_cleared": False,
                "event": "ConnectionRequestSent", "pc": hex(sent)}
    if pc != failed:
        raise RuntimeError("未知的 SendConnectResult 分支")
    # 跳过 Qt 日志与 shared-null 取址；原固件负责写入两个选中值并设置定时参数。
    shared_null = base + 0x600
    cpu.reg_write(reg.UC_ARM64_REG_X0, base)
    cpu.reg_write(reg.UC_ARM64_REG_X19, shared_null)
    cpu.mem_write(base + 16, struct.pack("<QQ", base + 0x400, base + 0x500))
    cpu.emu_start(clear, cleared, count=12)
    replaced = struct.unpack("<QQ", cpu.mem_read(base + 16, 16)) == (shared_null, shared_null)
    cpu.emu_start(timer, schedule - 4, count=12)  # 读实参，停在返回地址认证指令前
    if cpu.reg_read(reg.UC_ARM64_REG_PC) != schedule - 4:
        raise RuntimeError("未到达定时调用之前")
    return {"callback_input": False, "selection_cleared": replaced, "event": "RetryConnectionRequest",
            "retry_delay_ms": cpu.reg_read(reg.UC_ARM64_REG_W0), "pc": hex(schedule)}


def resolve(firmware_root: Path, version: str, target: str, records: list[tuple[str, str]]) -> dict:
    """输入可用表由测试提供。单桶故意制造碰撞，遍历、比较后是否命中及复制哪条由固件决定。"""
    if len(records) > 16:
        raise ValueError("合成表最多 16 项")
    digest, start, done, equals, take, taken, assign = VERSIONS[version]
    path = Path(firmware_root) / version / "elf/carplay"
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for page, data in _pages(path, digest, (start, take, equals, assign), path.stat().st_mtime_ns).items():
        cpu.mem_map(page, 4096)
        cpu.mem_write(page, data)
    # QString 对象保存合成句柄。下列两个 Qt 外部函数按字符串值比较和复制句柄。
    base = 0x2000000
    cpu.mem_map(base, 0x4000)
    head, table, buckets = base + 0x100, base + 0x200, base + 0x300
    lookup_key, out_key, out_service = base + 0x380, base + 0x390, base + 0x398
    put = lambda addr, n: cpu.mem_write(addr, struct.pack("<Q", n))
    get = lambda addr: int.from_bytes(cpu.mem_read(addr, 8), "little")
    keys = {1: target}
    put(lookup_key, 1)
    put(table + 8, head)
    put(head + 8, buckets)
    nodes = [base + 0x500 + i * 0x40 for i in range(len(records))]
    put(buckets, nodes[0] if nodes else head)
    for i, ((key, service), node) in enumerate(zip(records, nodes)):
        key_id, service_id = 2 * i + 2, 2 * i + 3
        keys.update({key_id: key, service_id: service})
        put(node, nodes[i + 1] if i + 1 < len(nodes) else head)
        put(node + 8, 1)
        put(node + 16, key_id)
        put(node + 24, service_id)
    comparisons = []

    def qt(uc, pc, size, data):
        arg0, arg1 = uc.reg_read(reg.UC_ARM64_REG_X0), uc.reg_read(reg.UC_ARM64_REG_X1)
        if pc == equals:
            match = keys[get(arg0)] == keys[get(arg1)]
            comparisons.append(match)
            uc.reg_write(reg.UC_ARM64_REG_X0, int(match))
        else:
            put(arg0, get(arg1))
        uc.reg_write(reg.UC_ARM64_REG_PC, uc.reg_read(reg.UC_ARM64_REG_LR))

    for pc in (equals, assign):
        cpu.hook_add(UC_HOOK_CODE, qt, begin=pc, end=pc)

    def run(first, end):
        cpu.emu_start(first, end, count=1000)
        if cpu.reg_read(reg.UC_ARM64_REG_PC) != end:
            raise RuntimeError("原始 carplay 查表未到预期出口")

    for register, value in ((20, table + 8), (21, 1), (22, lookup_key), (23, head), (24, 1)):
        cpu.reg_write(getattr(reg, f"UC_ARM64_REG_X{register}"), value)
    run(start, done)
    cpu.reg_write(reg.UC_ARM64_REG_X0, cpu.reg_read(reg.UC_ARM64_REG_X19))
    for register, value in ((22, table), (27, out_key), (26, out_service)):
        cpu.reg_write(getattr(reg, f"UC_ARM64_REG_X{register}"), value)
    run(take, taken)
    found = bool(cpu.reg_read(reg.UC_ARM64_REG_W20))
    return {"component": "carplay", "function": "AvailableDevices::findByBtMac",
            "sha256": digest, "key_comparisons": len(comparisons), "found": found,
            "service": keys[get(out_service)] if found else None,
            "inputs": "Qt single bucket, external QString equality and assignment",
            "pcs": [hex(start), hex(done), hex(take), hex(taken)]}
