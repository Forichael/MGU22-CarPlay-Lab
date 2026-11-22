"""在经过摘要校验的 Cinemo 固件中选服务、构造邀请，交给回环 UDP/TCP 对端。"""

from contextlib import ExitStack
from hashlib import sha256
from http.client import HTTPConnection, RemoteDisconnected, parse_headers
from io import BytesIO
from pathlib import Path
import socket
import struct

import dns.flags
import dns.message
import dns.name
import dns.rdatatype
import dns.rrset
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM
from unicorn import arm64_const as arm
from .available import resolve, send_result


LOCAL = "127.0.0.1"
SERVICE = "_carplay-ctrl._tcp.local."
INSTANCE = f"CarPlay-Ctrl-Lab.{SERVICE}"
HOSTNAME = "mgu-lab-phone.local."
RECEIVER_ID = 2199023255553
PHONE_BT_KEY = "02:00:00:00:00:2A"

# 176/177 号 ELF 和 unwind 范围。按独立核查的入口加载；不向运行时注入固件指令。
# 顺序为摘要、_SendConnect、发送命令回调、最佳服务回调和端点读取回调。
PROFILES = {
    "007_022_010": (
        "040efbd11f8223c1d78ab093018ab52e29c6a9277dd4788ebd4429c48e0918c2",
        0xAFEAC, 0xD70EC, 0xD66C8, 0xD5C60,
    ),
    "006_012_003": (
        "05fd54148f8d2d9e70d9821ba38ae88934b176a56c05be4d9ec0743aee26b95d",
        0xAFDCC, 0xD6FCC, 0xD65A8, 0xD5B40,
    ),
}


def _dns_sd(advertised, port, phone_key):
    """在回环临时 UDP 端口收发 DNS-SD 线格式。无服务时，监听端收到问题后保持沉默。"""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as responder:
        responder.bind((LOCAL, 0))
        client.bind((LOCAL, 0))
        client.settimeout(0.12 if not advertised else 2)
        responder.settimeout(2)
        query = dns.message.make_query(SERVICE, "PTR", id=0, flags=0)
        client.sendto(query.to_wire(), responder.getsockname())
        packet, peer = responder.recvfrom(4096)
        received = dns.message.from_wire(packet)
        question = received.question[0]
        if question.name != dns.name.from_text(SERVICE) or question.rdtype != dns.rdatatype.PTR:
            raise ValueError("控制服务查询的名称或类型错误")
        if advertised:
            reply = dns.message.make_response(received)
            reply.flags = dns.flags.QR | dns.flags.AA
            reply.answer.append(dns.rrset.from_text(SERVICE, 120, "IN", "PTR", INSTANCE))
            reply.additional.extend((
                dns.rrset.from_text(INSTANCE, 120, "IN", "SRV", f"0 0 {port} {HOSTNAME}"),
                dns.rrset.from_text(INSTANCE, 120, "IN", "TXT", f'"id={phone_key}" "srcvers=950.7.1"'),
                dns.rrset.from_text(HOSTNAME, 120, "IN", "A", LOCAL),
            ))
            responder.sendto(reply.to_wire(), peer)
        evidence = {"transport": "loopback-unicast-udp", "query": str(question.name),
                    "instance": None, "host": None, "address": None, "port": None, "phone_key": None}
        try:
            packet, source = client.recvfrom(4096)
        except TimeoutError:
            if advertised:
                raise
            return evidence
        if source != responder.getsockname():
            raise ValueError("DNS 回答来自意外端点")
        answer = dns.message.from_wire(packet)
        if not query.is_response(answer):
            raise ValueError("DNS 回答与本轮问题不符")
        ptr = answer.find_rrset(answer.answer, question.name, "IN", "PTR")[0]
        srv = answer.find_rrset(answer.additional, ptr.target, "IN", "SRV")[0]
        txt = answer.find_rrset(answer.additional, ptr.target, "IN", "TXT")[0]
        fields = dict(item.decode("ascii").split("=", 1) for item in txt.strings)
        ip = answer.find_rrset(answer.additional, srv.target, "IN", "A")[0].address
        if ip != LOCAL:
            raise ValueError("台架仅使用回环地址")
        evidence.update(instance=str(ptr.target), host=str(srv.target), address=ip, port=srv.port,
                        phone_key=fields["id"], srcvers=fields["srcvers"])
        return evidence


class _Cinemo:
    """单个控制器的正常连接路径。现场 ID、系统服务和平台容器均用固定台架输入。"""

    # 合成对象，地址仅在当前 Unicorn 实例有效。
    DATA = 0x400000
    OWNER, TABLE, CLIENT, CONTROLLER, ACTIVE, INACTIVE, SERVICE_OBJECT = range(DATA, DATA + 0xE00, 0x200)
    REQUESTED, ENTRY_NAME, HOST, HOST_WITH_SCOPE, HTTP_CLIENT, MESSAGE, GUARD = range(0x402000, 0x402E00, 0x200)
    STACK_END = 0x423000
    END = 0x423FF0
    REGISTER = (arm.UC_ARM64_REG_X0, arm.UC_ARM64_REG_X1, arm.UC_ARM64_REG_X2,
                arm.UC_ARM64_REG_X3, arm.UC_ARM64_REG_X4, arm.UC_ARM64_REG_X5)

    def __init__(self, root, version, dns_result, requested, receiver_id):
        digest, self.send, self.command, self.best, self.endpoint = PROFILES[version]
        data = (Path(root) / version / "elf/libNmeCarPlay.so").read_bytes()
        if sha256(data).hexdigest() != digest:
            raise ValueError(f"{version} Cinemo ELF SHA-256 校验失败")
        self.cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.cpu.ctl_set_cpu_model(arm.UC_CPU_ARM64_MAX)
        elf = ELFFile(BytesIO(data))
        for segment in elf.iter_segments():
            if segment["p_type"] == "PT_LOAD":
                address = segment["p_vaddr"]
                page = address & ~4095
                end = (address + segment["p_memsz"] + 4095) & ~4095
                self.cpu.mem_map(page, end - page)
                self.cpu.mem_write(address, segment.data())
        self.cpu.mem_map(self.DATA, 0x24000)
        self.cpu.reg_write(arm.UC_ARM64_REG_SP, self.STACK_END)
        self.cpu.reg_write(arm.UC_ARM64_REG_LR, self.END)
        self.cpu.reg_write(self.REGISTER[0], self.OWNER)
        self.cpu.reg_write(self.REGISTER[1], self.REQUESTED)
        self.dns_result = dns_result
        self.wire = {"headers": {}}
        self.trace = {
            "elf_sha256": digest, "entry": hex(self.send), "decision": None,
            "selected_service": None, "return_code": None, "callbacks": [],
            "boundary": None, "command": None,
        }

        self.string(self.REQUESTED, requested)
        self.qword(0x168F90, self.GUARD)  # __stack_chk_guard 外部数据符号
        for address in (0x16B1B0, 0x16A318):
            self.cpu.mem_write(address, struct.pack("<I", 100))  # 关闭诊断日志
        self.qword(self.OWNER + 0x98, self.TABLE)
        self.qword(self.OWNER + 0xA0, self.TABLE + (0x20 if dns_result["instance"] else 0))
        self.qword(self.OWNER + 0xB8, self.CLIENT)
        if dns_result["instance"]:
            self.string(self.ENTRY_NAME, dns_result["instance"])
            self.qword(self.TABLE, self.ENTRY_NAME)
            self.qword(self.TABLE + 0x18, self.CONTROLLER)
            self.qword(self.CONTROLLER + 8, self.CLIENT)
            self.qword(self.CONTROLLER + 0x20, self.ACTIVE)
            self.qword(self.CONTROLLER + 0x28, self.INACTIVE)
            self.cpu.mem_write(self.CLIENT + 0x30, b"\x01")
            self.qword(self.CLIENT + 0x50, receiver_id)
            self.string(self.HOST, dns_result["host"])
            self.qword(self.SERVICE_OBJECT + 0x10, self.SERVICE_OBJECT + 0x100)
            self.qword(self.SERVICE_OBJECT + 0x20, self.HOST)
            self.cpu.mem_write(self.SERVICE_OBJECT + 0x28, struct.pack("<H", dns_result["port"]))
            self.cpu.mem_write(self.SERVICE_OBJECT + 0x2C, struct.pack("<I", 1))
        self.bind_boundaries()

    def qword(self, address, value):
        self.cpu.mem_write(address, struct.pack("<Q", value))

    def read_qword(self, address):
        return struct.unpack("<Q", self.cpu.mem_read(address, 8))[0]

    def string(self, address, value):
        raw = value.encode("ascii")
        if not raw or b"\x00" in raw or len(raw) >= 256:
            raise ValueError("台架名称须为 1 至 255 字节的 ASCII 字符串")
        self.cpu.mem_write(address, raw + b"\x00")

    def read_string(self, address):
        return bytes(self.cpu.mem_read(address, 256)).split(b"\x00", 1)[0].decode("ascii")

    def hook(self, address, handler):
        def boundary(cpu, pc, size, user_data):
            arguments = [cpu.reg_read(r) for r in self.REGISTER]
            value = handler(*arguments)
            if value is not None:
                cpu.reg_write(self.REGISTER[0], value & 0xFFFFFFFFFFFFFFFF)
                cpu.reg_write(arm.UC_ARM64_REG_PC, cpu.reg_read(arm.UC_ARM64_REG_LR))
        self.cpu.hook_add(UC_HOOK_CODE, boundary, begin=address, end=address)

    def target(self, caller, offset):
        """只接受此已校验映像中的 BL，使用实际分支目标挂接系统/库服务。"""
        address = caller + offset
        opcode = struct.unpack("<I", self.cpu.mem_read(address, 4))[0]
        if opcode >> 26 != 0b100101:
            raise ValueError(f"{address:#x} 应为 BL")
        displacement = opcode & 0x3FFFFFF
        if displacement & 0x2000000:
            displacement -= 1 << 26
        return address + displacement * 4

    def bind_boundaries(self):
        # 系统互斥量、Cinemo 字符串比较。表遍历和所有资格分支运行固件代码。
        zero = lambda *args: 0
        first = lambda arg, *args: arg
        self.hook(self.target(self.send, 0x30), zero)
        self.hook(self.target(self.send, 0x148), zero)
        self.hook(self.target(self.send, 0xD8), lambda obj, key, *_:
                  int(self.read_string(self.read_qword(obj)) != self.read_string(key)))
        self.hook(self.target(self.command, 0x5C), self.dispatch)
        # CoreFoundation 集合含一个 Wi-Fi 服务或为空；固件运行候选选择代码。
        self.hook(self.target(self.best, 0x24), first)  # 复制集合键
        self.hook(self.target(self.best, 0x3C), lambda collection, *_: int(collection == self.ACTIVE))
        self.hook(self.target(self.best, 0x7C), lambda collection, index, *_:
                  self.SERVICE_OBJECT if collection == self.ACTIVE and index == 0 else 0)
        self.hook(self.target(self.best, 0x88), lambda collection, key, *_:
                  key if collection == self.ACTIVE and key == self.SERVICE_OBJECT else 0)
        self.hook(self.target(self.best, 0x9C), lambda dictionary, key, *_:
                  int(dictionary == self.SERVICE_OBJECT + 0x100 and self.read_string(key + 8) == "wifi"))
        self.hook(self.target(self.best, 0xB4), first)  # CFRetain
        self.hook(self.target(self.best, 0xCC), zero)  # CFRelease
        # 提取原命令回调实际使用的主机/端口、HTTP 首行与各头参数。
        self.hook(self.target(self.command, 0xD4), self.format_host)
        self.hook(self.target(self.command, 0xEC), lambda out, *_: self.qword(out, self.HTTP_CLIENT) or 0)
        for offset in (0x104, 0x110, 0x11C, 0x128, 0x14C):
            self.hook(self.target(self.command, offset), zero)  # 队列、日志、HTTP 客户端标志
        self.hook(self.target(self.command, 0x134), self.set_destination)
        self.hook(self.target(self.command, 0x154), lambda out, *_: self.qword(out, self.MESSAGE) or 0)
        self.hook(self.target(self.command, 0x184), self.format_path)
        self.hook(self.target(self.command, 0x1A4), self.request_line)
        self.hook(self.target(self.command, 0x1C4), self.header)
        self.hook(self.target(self.command, 0x210), self.numeric_header)
        self.hook(self.target(self.command, 0x22C), self.submit_http)

    def dispatch(self, queue, context, callback, *_):
        # 同步队列替身直接调用固件提供的函数指针，LR 仍指向原调用者。
        names = {self.command: "send_command", self.best: "copy_best_service",
                 self.endpoint: "read_resolved_endpoint"}
        if callback not in names:
            raise ValueError(f"未知的同步回调 {callback:#x}")
        self.trace["callbacks"].append(names[callback])
        if callback == self.endpoint:
            if self.read_qword(context) != self.SERVICE_OBJECT:
                raise ValueError("固件选择了意外的服务对象")
            self.trace["selected_service"] = self.dns_result["instance"]
        self.cpu.reg_write(self.REGISTER[0], context)
        self.cpu.reg_write(arm.UC_ARM64_REG_PC, callback)

    def format_host(self, out, fmt, host, interface, *_):
        if self.read_string(fmt) != "%s%%%u":
            raise ValueError("未知的主机格式")
        self.string(self.HOST_WITH_SCOPE, f"{self.read_string(host)}%{interface}")
        self.qword(out, self.HOST_WITH_SCOPE)
        return 0

    def set_destination(self, client, host, port, *_):
        self.wire.update(destination=self.read_string(host), port=port)
        return 0

    def format_path(self, out, length, flags, capacity, fmt, command):
        template = self.read_string(fmt)
        if template != "/ctrl-int/1/%s":
            raise ValueError("未知的邀请路径模板")
        path = template % self.read_string(command)
        if len(path) + 1 > min(length, capacity):
            raise ValueError("邀请路径超长")
        self.string(out, path)
        return len(path)

    def request_line(self, message, method, path, protocol, *_):
        self.wire.update(method=self.read_string(method), path=self.read_string(path),
                         protocol=self.read_string(protocol))
        return 0

    def header(self, message, name, value, *_):
        self.wire["headers"][self.read_string(name)] = self.read_string(value)
        return 0

    def numeric_header(self, message, name, fmt, value, *_):
        if self.read_string(fmt) != "%llu":
            raise ValueError("未知的设备 ID 格式")
        self.wire["headers"][self.read_string(name)] = str(value)
        return 0

    def submit_http(self, client, message, *_):
        if client != self.HTTP_CLIENT or message != self.MESSAGE:
            raise ValueError("固件提交了意外的 HTTP 对象")
        self.trace.update(decision="submit_connect", boundary="HTTPClientSendMessageSync", command=self.wire)
        self.cpu.emu_stop()

    def run(self):
        self.cpu.emu_start(self.send, self.END, count=4000)
        if self.trace["decision"] is None:
            if self.cpu.reg_read(arm.UC_ARM64_REG_PC) != self.END:
                raise RuntimeError("Cinemo 在指令上限内没有返回或提交请求")
            code = self.cpu.reg_read(arm.UC_ARM64_REG_W0)
            self.trace.update(decision="no_submission", return_code=code, boundary="_SendConnect_return")
        return self.trace


def _fixture_reply(peer, accept, responds, receiver_id):
    peer.settimeout(2)
    with peer.makefile("rb") as stream:
        line = stream.readline(2048).decode("ascii").rstrip("\r\n")
        headers = parse_headers(stream)
    if line != "GET /ctrl-int/1/connect HTTP/1.1" or headers.get("AirPlay-Receiver-Device-ID") != str(receiver_id):
        status = "400 Bad Request"
    else:
        status = "200 OK" if accept else "403 Forbidden"
    if responds:
        peer.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("ascii"))
    return line.rsplit(" ", 1)[0]


def _http(command, record, listener, phone_accepts, phone_responds, receiver_id):
    # 只允许拨已用同轮 PTR -> SRV -> A 答案验证的本机端点。
    host, separator, interface = command["destination"].rpartition("%")
    if (host != record["host"] or not separator or interface != "1" or
            command["port"] != record["port"] or record["address"] != LOCAL):
        raise ValueError("固件提交的端点与本轮 DNS-SD 解析不符")
    if command["protocol"] != "HTTP/1.1":
        raise ValueError("未知的 HTTP 版本")
    result = {"address": LOCAL, "port": command["port"], "result": None, "http_status": None,
              "request_seen": None}
    client = HTTPConnection(LOCAL, command["port"], timeout=4)
    try:
        with ExitStack() as stack:
            stack.callback(client.close)
            client.connect()
            client.putrequest(command["method"], command["path"], skip_host=True, skip_accept_encoding=True)
            for name, value in command["headers"].items():
                client.putheader(name, value)
            client.endheaders()
            if listener is not None:
                peer, _ = listener.accept()
                with_peer = stack.enter_context(peer)
                result["request_seen"] = _fixture_reply(with_peer, phone_accepts, phone_responds, receiver_id)
                if not phone_responds:
                    client.sock.settimeout(0.12)
            reply = stack.enter_context(client.getresponse())
            result.update(result="http_response", http_status=reply.status)
    except ConnectionRefusedError:
        result["result"] = "connection_refused"
    except TimeoutError:
        result["result"] = "timeout"
    except (RemoteDisconnected, ConnectionResetError):
        result["result"] = "peer_closed"
    return result


def exercise_control(firmware_root, version, *, dial_requested, advertised=True, fast_reconnect=False,
                     phone_port=None, phone_accepts=True, phone_responds=True, receiver_id=RECEIVER_ID,
                     requested_name=INSTANCE, target_bt_key=None, advertised_bt_key=PHONE_BT_KEY):
    """运行事先配对的合成记录。fast_reconnect 注入端点刷新，重试时机由台架指定。

    phone_port 指定已启动的回环手机对端。默认手机负载只检查 HTTP 字节并按指定状态应答。
    advertised=False 表示本轮无控制服务；它独立于是否执行上层拨号动作。
    """
    if version not in PROFILES:
        raise ValueError(f"未知固件版本 {version}")
    if not 0 < receiver_id < 2**64:
        raise ValueError("receiver_id 超出范围")
    if phone_port is not None:
        if not 1 <= phone_port <= 65535 or not (phone_accepts and phone_responds):
            raise ValueError("外部手机只有端口由台架指定，应答由该进程决定")
    report = {
        "dial_requested": dial_requested, "advertised": advertised, "fast_reconnect": fast_reconnect,
        "phone_backend": "caller_loopback" if phone_port is not None else "loopback_fixture",
        "dns": [], "native": [], "lookups": [], "attempts": [], "http_status": None, "invitation_accepted": False,
        "acceptance_scope": "invitation_accepted 表示控制 HTTP 返回 2xx；APP 收据和邀请回调由手机进程另行观测。",
        "inputs": {
            "controller_name": requested_name, "receiver_id": receiver_id,
            "service_update": "台架把本轮 PTR 实例名写入合成控制器表，把 SRV 主机和端口写入服务对象",
            "retry": "陈旧端口返回拒绝后由台架刷新 DNS-SD 并发起第二次调用" if fast_reconnect else None,
        },
    }
    with ExitStack() as stack:
        listener = None
        if phone_port is None:
            listener = stack.enter_context(socket.socket())
            listener.bind((LOCAL, 0))
            listener.listen(1)
            listener.settimeout(2)
            phone_port = listener.getsockname()[1]
        endpoints = [(phone_port, listener, None)]
        phase = "current_visit"
        if fast_reconnect and advertised and dial_requested:
            # 上一代监听真实开放时获取其记录；返车首次拨号直接使用已保存的解析结果。
            with socket.socket() as old_listener:
                old_listener.bind((LOCAL, 0))
                old_listener.listen(1)
                old_port = old_listener.getsockname()[1]
                cached = _dns_sd(True, old_port, advertised_bt_key)
                cached["phase"] = "previous_visit"
            # 在同一端口保留未 listen 的 socket，防止误拨到后来取得该端口的其他服务。
            retired = stack.enter_context(socket.socket())
            retired.bind((LOCAL, old_port))
            endpoints.insert(0, (old_port, None, cached))
            phase = "after_refusal"
        for port, phone, cached in endpoints:
            if cached is None:
                record = _dns_sd(advertised, port, advertised_bt_key)
                record["phase"] = phase
            else:
                record = cached
            report["dns"].append(record)
            if not dial_requested:
                break
            lookup_name = requested_name
            if target_bt_key is not None:
                table = [(record["phone_key"], record["instance"])] if record["instance"] else []
                lookup = resolve(firmware_root, version, target_bt_key, table)
                report["lookups"].append(lookup)
                if not lookup["found"]:
                    break
                lookup_name = lookup["service"]
            native = _Cinemo(firmware_root, version, record, lookup_name, receiver_id).run()
            report["native"].append(native)
            if native["decision"] != "submit_connect":
                break
            attempt = _http(native["command"], record, phone, phone_accepts, phone_responds, receiver_id)
            report["attempts"].append(attempt)
            status = attempt["http_status"]
            report.update(http_status=status, invitation_accepted=status is not None and 200 <= status < 300)
            if cached is not None and attempt["result"] == "connection_refused":
                # 独立注入“未发出”回调。实车 RST 与此 IPC 没有一一对应的证据。
                retry = send_result(firmware_root, version, False)
                report["retry"] = retry
                if retry["retry_delay_ms"] is None:
                    break
            else:
                break
    return report
