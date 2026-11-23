"""执行蓝牙命令应答的 pending ID 检查。一个测试实例始终使用同一回调管理器。"""

from unicorn.arm64_const import UC_ARM64_REG_SP

from .firmware import DEFAULT_ROOT, RAM, SP
from .producer226 import Producer


class Pending:
    def __init__(self, version):
        self.m = Producer(DEFAULT_ROOT, version)
        self.base = RAM + 0x14000
        self.node = RAM + 0x15A00
        self.header = self.base + 8 + 0x10 + 8
        self.seed(None)

    def seed(self, token):
        m, head, node = self.m, self.header, self.node
        m.put(head + 8, node if token is not None else 0)
        for field in (16, 24):
            m.put(head + field, node if token is not None else head)
        m.put(head + 32, int(token is not None))
        if token is not None:
            m.put(node, 1, 4)  # 已登记一条黑色根节点，两个子树均空。
            m.put(node + 8, head)
            m.put(node + 0x20, token, 4)

    def complete(self, token, error, transport=0, *, retry_budget=0):
        m = self.m
        cb = m.symbol("_ZN11CAPIWrapper9cbConnectE")
        cancel = m.symbol("_ZN22PendingCallbackManager14cancelCallbackE")
        # 三条日志分支仅略去数字格式化、日志输出及临时字符串析构。
        # 保留查表、消费 ID、区分已取消与重复应答的控制流。
        skips = {}
        for offset in (*range(0x88, 0x108, 4), *range(0x1B4, 0x210, 4)):
            addr = cancel + offset
            if not any(begin <= addr <= end for begin, end, _ in m.uc.mem_regions()):
                m._load_page(addr)
            if m.read(addr, 4) >> 26 == 37:
                skips[addr] = None
        m.uc.reg_write(UC_ARM64_REG_SP, SP)
        m.put(SP, token, 4)  # 方法的第九个参数。
        m.reg(0, self.base)
        m.reg(1, self.base + 0x600)
        m.reg(2, self.base + 0x630)
        m.reg(4, 5)
        m.reg(7, 0)
        m.put(self.base + 0x600, transport, 4)
        m.put(self.base + 0x638, error, 1)
        pc = m.run(
            "CAPIWrapper.cbConnect.consumeIdAndClassify",
            cb,
            cb + 0xE20,
            cb + 0x120,
            stubs=skips,
        )
        accepted = pc == cb + 0x120
        frame = m.uc.reg_read(UC_ARM64_REG_SP)
        initial = m.read(frame + 0x8C, 4) if accepted else None
        row = {
            "id": token,
            "error": error,
            "transport_status": transport,
            "accepted_id": accepted,
            "preliminary_command_result": initial,
            "remaining": m.read(self.header + 32, 8),
            "callback_result": None,
            "native_retry_branch": None,
        }
        if initial == 2:
            # 正常找到设备记录、没有其他接管任务；变体配置的重试额度由用例给入。
            # 中间略去日志及设备记录接口；资格和最终状态转换均由本版本执行。
            m.put(frame + 0x198 + 8, 42, 2)
            m.put(frame + 0x8A, retry_budget, 1)
            m.put(frame + 0xBF8, 1, 1)
            branch = m.run(
                "cbConnect.cap5RetryEligibility", cb + 0x6DC, cb + 0x738, cb + 0x954
            )
            row["native_retry_branch"] = branch == cb + 0x954
            if branch == cb + 0x738:
                m.run("cbConnect.convertBluezError", cb + 0x93C, cb + 0x94C)
                row["callback_result"] = m.reg(1)
        return row


def cases(version):
    rows = {}
    for error in (0, 2, 6, 12, 13, 14):
        mgr = Pending(version)
        mgr.seed(100)
        rows[str(error)] = [
            mgr.complete(99, error),
            mgr.complete(100, error),
            mgr.complete(100, error),
        ]
        if [(x["accepted_id"], x["remaining"]) for x in rows[str(error)]] != [
            (False, 1),
            (True, 0),
            (False, 0),
        ]:
            raise AssertionError(rows[str(error)])
    return rows
