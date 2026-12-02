#!/usr/bin/env python3
"""Run the isolated L3 suite as root in WSL2 and audit the br67 captures."""

import argparse
from collections import Counter
from contextlib import contextmanager
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import uuid

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from mgu_lab.triage import analyze
from mgu_lab.triage.app_log_reader import read_text
from mgu_lab.triage.corpus import _iphone, corpus_paths
from mgu_lab.triage.inventory import Source
from mgu_lab.triage.pcap_reader import tshark_path
from mgu_lab.triage.report import write_report
from tools.l3_net_bench.common import wire_event
from tools.l3_net_bench.frame_checks import SCENARIOS, inspect_capture
from tools.l3_net_bench.hu_mdns_ctrl import HU_IPV4
from tools.l3_net_bench.native_checks import dbus_accept, firmware_roles, native_cafe, sdp_exchange


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
P1, P2 = 64046, 64289


def relative(path):
    return path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)


def invoke(argv, *, env=None, timeout=30):
    with subprocess.Popen(argv, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          encoding="utf-8", errors="replace", start_new_session=True) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        finally:
            if proc.poll() is None:
                proc.terminate()  # Allow env_setup.sh's EXIT trap to run.
                try:
                    proc.communicate(timeout=12)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
    if proc.returncode != 0:
        raise RuntimeError(f"{argv!r} exited {proc.returncode}\n{stdout}{stderr}".strip())
    return stdout, stderr


def wait_for(read, *, within=8, child=None):
    deadline = time.monotonic() + within
    while True:
        if value := read():
            return value
        if child is not None and child.process.poll() is not None:
            raise RuntimeError(f"{child.stdout.name}: PID {child.process.pid} exited "
                               f"{child.process.returncode}. See {child.stderr.name}")
        if time.monotonic() >= deadline:
            raise TimeoutError(f"readiness timed out ({child.stdout.name if child else 'interface addresses'})")
        time.sleep(0.025)


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines(keepends=True)
            if line.endswith("\n")]


class Child:
    def __init__(self, argv, stdout, stderr, *, input_pipe=False, stop_signal=signal.SIGTERM):
        self.argv, self.stdout, self.stderr = argv, stdout, stderr
        self.input_pipe, self.stop_signal = input_pipe, stop_signal
        self.command_id = 0

    def __enter__(self):
        with self.stdout.open("wb") as stdout, self.stderr.open("wb") as stderr:
            self.process = subprocess.Popen(
                self.argv, cwd=ROOT, stdin=subprocess.PIPE if self.input_pipe else subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, encoding="utf-8", start_new_session=True,
            )
        return self

    def __exit__(self, *_):
        try:
            if self.process.poll() is None:
                self.process.send_signal(self.stop_signal)
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
        finally:
            if self.process.stdin is not None:
                self.process.stdin.close()

    def send(self, line):
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()

    def event(self, predicate, *, within=8):
        def find():
            return next((row for row in read_jsonl(self.stdout) if predicate(row)), None)

        return wait_for(find, within=within, child=self)

    def command(self, op, **fields):
        self.command_id += 1
        self.send(json.dumps(dict(op=op, id=self.command_id, **fields)))
        row = self.event(lambda e: e.get("command_id") == self.command_id)
        if row["event"] != "command_completed":
            raise RuntimeError(f"phone {op}: {row['detail']}")
        return row


class AssociationError(RuntimeError):
    pass


class Environment:
    def __init__(self, directory):
        self.owner = uuid.uuid4().hex
        self.directory = directory
        self.mode = None
        self.setups = []

    def command(self, action, *options):
        env = {**os.environ, "L3_BENCH_OWNER": self.owner, "L3_BENCH_PYTHON": sys.executable,
               "L3_BENCH_LOG_DIR": str(self.directory / "network")}
        return invoke(["bash", str(HERE / "env_setup.sh"), action, *options], env=env)

    def setup(self, mode):
        stdout, stderr = self.command("up", "--mode", mode, "--defer-phone")
        fields = dict(line.split("=", 1) for line in stdout.splitlines() if "=" in line)
        self.mode = fields["mode"]
        self.phone = fields["phone_interface"]
        if self.mode not in ("hwsim", "veth"):
            raise ValueError(f"invalid network setup status: {stdout}")
        self.setups.append({"requested_mode": mode, "mode": self.mode, "phone_interface": self.phone,
                            "log_dir": relative(self.directory / "network"), "stderr": stderr.strip()})

    @staticmethod
    def address_info(namespace, interface):
        raw, _ = invoke(["ip", "-n", namespace, "-j", "address", "show", "dev", interface])
        info, = json.loads(raw)
        return info

    def attach(self):
        try:
            self.command("link-up")
        except RuntimeError as error:
            raise AssociationError(str(error)) from error
        def carrier():
            info = self.address_info("ns_phone", self.phone)
            return info if {"UP", "LOWER_UP"} <= set(info["flags"]) else None

        try:
            details = wait_for(carrier, within=3)
        except TimeoutError as error:
            raise AssociationError(f"{self.phone} did not attain carrier") from error
        if any(a["family"] == "inet" for a in details["addr_info"]):
            raise RuntimeError("DHCP must begin with an unconfigured IPv4 interface")
        link = (invoke(["ip", "netns", "exec", "ns_phone", "iw", "dev", self.phone, "link"])[0].strip()
                if self.mode == "hwsim" else None)
        return {"flags": details["flags"], "interface": self.phone, "iw_link": link}

    def lease(self):
        output, _ = invoke(["ip", "netns", "exec", "ns_phone", sys.executable,
                            str(HERE / "dhcp_client.py"), self.phone])
        return json.loads(output)

    def addresses(self, lease):
        def ready():
            result = []
            for namespace, device, ipv4 in (("ns_hu", "br67", HU_IPV4),
                                           ("ns_phone", self.phone, lease["address"])):
                addresses = self.address_info(namespace, device)["addr_info"]
                if not any(a["family"] == "inet" and a["local"] == ipv4 and a["prefixlen"] == 20
                           for a in addresses):
                    return None
                link_local = next((a["local"] for a in addresses if a["family"] == "inet6"
                                   and ipaddress.IPv6Address(a["local"]).is_link_local
                                   and not a.get("tentative") and not a.get("dadfailed")
                                   and not {"tentative", "dadfailed"}.intersection(a.get("flags", []))), None)
                if not link_local:
                    return None
                result.append(link_local)
            return {"hu_ipv6": result[0], "ipv6": result[1], "ipv4": lease["address"]}

        return wait_for(ready)

    def detach(self):
        self.command("link-down")
        info = self.address_info("ns_phone", self.phone)
        if {"UP", "LOWER_UP"}.intersection(info["flags"]) or any(
            a["family"] == "inet" for a in info["addr_info"]
        ):
            raise RuntimeError(f"phone did not lose carrier and its lease: {info!r}")
        link = (invoke(["ip", "netns", "exec", "ns_phone", "iw", "dev", self.phone, "link"])[0].strip()
                if self.mode == "hwsim" else None)
        if link is not None and link != "Not connected.":
            raise RuntimeError(f"phone did not disassociate: {link}")
        return {"flags": info["flags"], "interface": self.phone, "iw_link": link}


def _ns_python(namespace, module, *args):
    return ["ip", "netns", "exec", namespace, sys.executable, "-m", f"tools.l3_net_bench.{module}", *args]


@contextmanager
def capture(pcap, diagnostic):
    argv = ["ip", "netns", "exec", "ns_hu", "tcpdump", "-n", "-i", "br67",
            "-Z", "root", "-s", "0", "--immediate-mode", "-U", "-w", str(pcap)]
    with Child(argv, pcap.with_suffix(".tcpdump.stdout"), diagnostic, stop_signal=signal.SIGINT) as child:
        wait_for(lambda: "listening on br67" in diagnostic.read_text(errors="replace"), child=child)
        try:
            yield child
        finally:
            # Give tcpdump time to write packets still in flight before SIGINT.
            time.sleep(0.3)


def capture_metrics(log, child):
    text = log.read_text(errors="replace") if log.is_file() else ""
    captured = re.search(r"(\d+) packets? captured", text)
    dropped = re.search(r"(\d+) packets? dropped by kernel", text)
    status = child.process.returncode if child else None
    frames = int(captured[1]) if captured else None
    drops = int(dropped[1]) if dropped else None
    return {"interface": "br67", "stderr": relative(log), "ready": "listening on br67" in text,
            "returncode": status, "captured": frames, "kernel_drops": drops,
            "passed": status == 0 and bool(frames) and drops == 0}


class Case:
    def __init__(self, name, env, tshark):
        self.name, self.env, self.tshark = name, env, tshark
        self.directory = env.directory
        self.pcap = self.directory / f"{name}.pcap"
        self.journal = self.directory / f"{name}.suite.jsonl"
        self.logs = [self.journal]
        self.plan = {"leases": [], "exchanges": [], "goodbyes": []}
        self.result = {"pcap": relative(self.pcap), "evidence_plan": self.plan, "passed": False,
                       "errors": []}
        self.phone_log = self.directory / f"{name}.phone.jsonl"

    def mark(self, event, epoch, **fields):
        row = wire_event("suite", event, epoch, **fields)
        with self.journal.open("a", encoding="utf-8", newline="\n") as stream:
            print(json.dumps(row, ensure_ascii=False), file=stream)
        return row["time_epoch"]

    def attach(self, epoch):
        self.mark("link_up_requested", epoch, mode=self.env.mode)
        state = self.env.attach()
        self.mark("link_up_observed", epoch, detail=state)
        lease = dict(self.env.lease(), network_epoch=epoch)
        self.plan["leases"].append(lease)
        self.mark("dhcp_bound", epoch, detail=lease)
        return self.env.addresses(lease)

    @contextmanager
    def phone(self, network, epoch, port):
        self.logs.append(self.phone_log)
        command = _ns_python("ns_phone", "phone_net_responder", "--control-stdin",
                             "--interface", self.env.phone, "--ipv4", network["ipv4"],
                             "--ipv6", network["ipv6"], "--port", str(port), "--epoch", str(epoch))
        with Child(command, self.phone_log, self.phone_log.with_suffix(".stderr"), input_pipe=True) as child:
            child.event(lambda e: e["event"] == "network_online" and e["port"] == port)
            yield child
            child.command("stop")
            if child.process.wait(timeout=5) != 0:
                raise RuntimeError(f"phone exited {child.process.returncode}")

    def invite(self, phone, name, network, epoch, port, *, old_port=None, no_refresh=False,
               stale_epoch=None):
        status = None if no_refresh else 409 if stale_epoch is not None else 200
        plan = {"name": name, "network_epoch": epoch, "port": port, "status": status, **network,
                "start": self.mark("invite_window_start", epoch, stage=name, port=port)}
        if old_port is not None:
            plan["old_port"] = old_port
        if stale_epoch is not None:
            plan["request_epoch"] = stale_epoch
        log = self.directory / f"{self.name}.{name}.hu.jsonl"
        self.logs.append(log)
        argv = _ns_python("ns_hu", "hu_mdns_ctrl", "--ipv6", network["hu_ipv6"], "--epoch", str(epoch))
        if stale_epoch is not None:
            argv += ["--request-epoch", str(stale_epoch)]
        if old_port is not None:
            argv.append("--await-dial")
        if no_refresh:
            argv.append("--no-mdns-refresh")
        with Child(argv, log, log.with_suffix(".stderr"), input_pipe=old_port is not None) as hu:
            if old_port is not None:
                selected = hu.event(lambda e: e["event"] == "endpoint_selected")
                if selected["port"] != old_port:
                    raise RuntimeError(f"expected initial SRV {old_port}, got {selected}")
                phone.command("rotate", port=port, publish=not no_refresh)
                hu.send("dial")
            code = hu.process.wait(timeout=14)
        events = read_jsonl(log)
        dials = [e["tcp"] for e in events if e["event"] == "tcp_dial"]
        outcome = next((e["status"] for e in events if e["event"] == "invite_finished"), ...)
        want_dials = 2 if old_port is not None and not no_refresh else 1
        if code != (0 if status == 200 else 1) or outcome != status or len(dials) != want_dials:
            raise RuntimeError(f"{name}: HU exit={code}, HTTP={outcome!r}, dials={dials!r}. "
                               f"See {relative(log)}")
        plan["first_tcp"] = dials[0]
        plan["tcp"] = dials[-1] if status is not None else None
        if old_port is not None:
            failed = [e for e in events if e["event"] == "connection_failed"]
            cleared = [e for e in events if e["event"] == "selection_cleared"]
            refreshed = [e for e in events if e["event"] == "refresh_started"]
            if (len(failed) != 1 or failed[0]["error"] != "ConnectionRefusedError" or len(cleared) != 1
                or (not no_refresh and (len(refreshed) != 1 or refreshed[0]["delay_ms"] < 200))
                or (no_refresh and refreshed)):
                raise RuntimeError(f"{name}: unexpected HU failure/retry events, see {relative(log)}")
            plan["retry_events"] = {"failure": failed[0], "selection_cleared": cleared[0],
                                    "refresh": refreshed[0] if refreshed else None}
        if no_refresh:
            time.sleep(0.25)
        else:
            phone.event(lambda e: e["event"] == "http_response" and e["tcp"] == plan["tcp"])
        plan["end"] = self.mark("invite_window_end", epoch, stage=name, status=status)
        self.plan["exchanges"].append(plan)

    def lock_cycle(self, phone, network, *, before, after, old_port, port, name):
        start = self.mark("goodbye_requested", before, stage=name, port=old_port)
        phone.command("announce", goodbye=True)
        end = self.mark("goodbye_sent", before, stage=name, port=old_port)
        self.plan["goodbyes"].append(dict(network, name=name, port=old_port, start=start, end=end))
        self.mark("link_down_requested", before, stage=name)
        down = self.env.detach()
        mark = self.mark("link_down_observed", before, stage=name, detail=down)
        phone.command("offline", epoch=after)
        self.mark("network_epoch_advanced", after, stage=name, previous_epoch=before)
        if before == 1:
            firmware = firmware_roles()
            self.result["firmware"] = dict(firmware, trigger={"link_down_time": mark, "network_epoch": before})
            self.mark("firmware_teardown_replayed", after, status=firmware["status"])
        new = self.attach(after)
        phone.command("online", port=port, ipv4=new["ipv4"], ipv6=new["ipv6"])
        self.invite(phone, f"stale_{name}", new, after, port, stale_epoch=before)
        self.invite(phone, name, new, after, port)
        return new, {"previous_epoch": before, "network_epoch": after, "old_port": old_port,
                     "port": port, "link_down": down, "link_down_time": mark}

    def bluetooth(self):
        directory = self.directory / self.name
        directory.mkdir()
        self.mark("private_bus_started", 1)
        bus = dbus_accept(directory)
        for key in ("client_log", "peer_log", "launcher_log"):
            if key in bus:
                bus[key] = relative(Path(bus[key]))
        self.mark("private_bus_finished", 1, status=bus["status"])
        native = native_cafe()
        sdp = sdp_exchange()
        matches = native["status"] == "offline_required" or (
            native["passed"] and native["request_hex"] == sdp["hu_to_phone"]["request_hex"]
            and native["response_hex"] == sdp["hu_to_phone"]["response_hex"])
        self.result["bluetooth"] = {"private_dbus": bus, "l1": native, "sdp": sdp,
                                    "native_sdp_match_or_offline_required": matches}
        self.plan["before_dhcp"] = self.mark("bt_wifi_handoff", 1, channel=sdp["hu_to_phone"]["rfcomm_channel"])

    def exercise(self):
        if self.name == "bt_to_wifi_handoff":
            self.bluetooth()
        network = self.attach(1)
        with self.phone(network, 1, P1) as phone:
            if self.name in ("iphone_stale_port_rst", "no_dns_refresh"):
                negative = self.name == "no_dns_refresh"
                self.invite(phone, "no_dns_refresh" if negative else "refresh", network, 1, P2,
                            old_port=P1, no_refresh=negative)
            elif self.name == "lock_drop_reassoc":
                self.invite(phone, "initial", network, 1, P1)
                network, r3 = self.lock_cycle(phone, network, before=1, after=2, old_port=P1, port=P1, name="r3")
                _, rotate = self.lock_cycle(phone, network, before=2, after=3, old_port=P1, port=P2, name="204")
                self.result["policies"] = {"r3": r3, "204": rotate}
            else:
                self.invite(phone, "invite", network, 1, P1)

    def check_receipts(self):
        events = read_jsonl(self.phone_log) if self.phone_log.is_file() else []
        receipts = [row for row in events if row["event"] == "receipt"]
        replies = [row for row in events if row["event"] == "http_response"]
        rejected = [row for row in events if row["event"] == "stale_epoch_rejected"]
        invites = self.plan["exchanges"]
        wants = [exchange for exchange in invites if exchange["status"] == 200]
        stale = [exchange for exchange in invites if exchange["status"] == 409]

        def matches(row, invite):
            return (row["network_epoch"] == invite["network_epoch"] and row["tcp"] == invite["tcp"]
                    and invite["start"] <= row["time_epoch"] <= invite["end"])

        return {
            "receipts": receipts,
            "rejected": rejected,
            "passed": (len(receipts) == len(wants) and len(rejected) == len(stale)
                       and len(replies) == len(wants) + len(stale)
                       and len({r["receipt_id"] for r in receipts}) == len(wants)
                       and all(sum(matches(r, e) for r in receipts) == 1 for e in wants)
                       and all(sum(matches(r, e) and r["status"] == 409 and r["receipt_id"] is None
                                   for r in rejected) == 1 for e in stale)
                       and all(sum(matches(r, e) and r["status"] == e["status"] for r in replies) == 1
                               for e in invites if e["status"] is not None)),
        }

    def triage(self):
        trace = analyze(self.pcap, mode="iphone" if self.name == "iphone_stale_port_rst" else "hypercar",
                        tshark=self.tshark)
        expected = [e for e in self.plan["exchanges"] if e["status"] is not None]
        sessions = trace["control_sessions"]

        def match(invite, session):
            flow = invite["tcp"]
            return (session["control"]
                    and (session["source"], session["source_port"], session["destination"],
                         session["destination_port"]) == (flow["src"], flow["sport"], flow["dst"], flow["dport"])
                    and sum(reply["status_code"] == invite["status"] for reply in session["http"]) == 1)

        events = []
        for path in self.logs:
            if path.is_file():
                _, wire = read_text(Source(path.name, "wire", path.stat().st_size, path=path))
                events.extend(wire)
        events.sort(key=lambda e: (e["epoch"] or 0, e["file"], e["line"]))
        recoveries = trace["old_port_recoveries"]
        recovery_ok = self.name != "iphone_stale_port_rst" or (
            len(recoveries) == 1 and recoveries[0].get("status") == "observed"
            and (recoveries[0]["old_port"], recoveries[0]["new_port"]) == (P1, P2))
        return {
            "last_passed_stage": trace["last_passed_stage"], "coverage": trace["coverage"]["pcap"],
            "first_divergence": trace["first_divergence"], "old_port_recoveries": recoveries,
            "control_sessions": [s for s in sessions if s["control"]],
            "packet_events": dict(Counter(e["kind"] for e in trace["timeline"])),
            "wire_logs": [relative(path) for path in self.logs if path.is_file()],
            "wire_events": dict(Counter(e["detail"].get("event", "unknown") for e in events)),
            "wire_span": [events[0]["raw_time"], events[-1]["raw_time"]] if events else None,
            "passed": (bool(events) and all(e["epoch"] is not None for e in events) and recovery_ok
                       and all(sum(match(e, s) for s in sessions) == 1 for e in expected)),
        }

    def error(self, stage, error):
        self.result["errors"].append({"stage": stage, "type": type(error).__name__, "message": str(error),
                                      **({"stderr": error.stderr} if getattr(error, "stderr", None) else {})})

    def run(self):
        diagnostic = self.directory / f"{self.name}.tcpdump.log"
        child = None
        try:
            with capture(self.pcap, diagnostic) as child:
                self.mark("capture_ready", 1, detail="br67")
                try:
                    self.exercise()
                except Exception as error:
                    self.error("exercise", error)
                finally:
                    try:
                        self.env.detach()
                    except Exception as error:
                        self.error("detach", error)
        except Exception as error:
            self.error("capture", error)
        self.result["capture"] = capture_metrics(diagnostic, child)
        try:
            if self.pcap.is_file():
                self.result["tshark"] = inspect_capture(self.pcap, self.tshark, self.plan)
                self.result["triage"] = self.triage()
            self.result["receipts"] = self.check_receipts()
        except Exception as error:
            self.error("audit", error)
        self.result["passed"] = (
            not self.result["errors"]
            and all(self.result.get(key, {}).get("passed") for key in ("capture", "tshark", "triage", "receipts"))
            and self.result["capture"]["captured"] == self.result["tshark"]["frames"]
        )
        if self.name == "lock_drop_reassoc":
            firmware = self.result.get("firmware", {})
            policies = self.result.get("policies", {})
            self.result["passed"] &= (len(policies) == 2 and policies["r3"]["old_port"] == policies["r3"]["port"]
                                      and policies["204"]["old_port"] != policies["204"]["port"]
                                      and (firmware.get("passed") is True or firmware.get("status") == "offline_required"))
        elif self.name == "bt_to_wifi_handoff":
            bt = self.result.get("bluetooth", {})
            bus = bt.get("private_dbus", {})
            self.result["passed"] &= (
                (bus.get("passed") is True or bus.get("status") == "artifacts_unavailable")
                and bt.get("native_sdp_match_or_offline_required") is True
                and bt.get("sdp", {}).get("passed") is True
            )
        return self.result


def golden_reference(tshark):
    path = corpus_paths(ROOT.parent / "docs")["iphone"]
    if not path.is_file():
        return {"status": "reference_unavailable", "path": str(path)}
    result = analyze(path, mode="iphone", tshark=tshark)
    _iphone(result)
    reference, = result["old_port_recoveries"]
    return {"status": "observed", "capture": path.name, "recovery": reference,
            "rst_to_srv_ms": round((reference["advertisement"]["epoch"] - reference["rst_ack"]["epoch"]) * 1000, 3),
            "rst_to_new_syn_ms": round((reference["new_syn"]["epoch"] - reference["rst_ack"]["epoch"]) * 1000, 3)}


def artifact_directory():
    base = ROOT / "out/l3"
    try:
        base.mkdir(parents=True)
        return base
    except FileExistsError:
        stamp = wire_event("suite", "run", 0)["timestamp"].replace(":", "").replace(".", "")
        directory = base / f"run-{stamp}-{uuid.uuid4().hex[:8]}"
        directory.mkdir()
        return directory


def run_suite(mode, out, tshark):
    directory = artifact_directory()
    env = Environment(directory)
    cases = {name: {"passed": False} for name in SCENARIOS}
    report = {"schema_version": 1, "requested_mode": mode, "mode": None,
              "artifacts": relative(directory), "setups": env.setups, "scenarios": cases, "errors": []}
    try:
        env.setup(mode)
        report["mode"] = env.mode
        cases["cold_invite"] = Case("cold_invite", env, tshark).run()
        cold_errors = cases["cold_invite"]["errors"]
        if mode == "auto" and env.mode == "hwsim" and any(e["type"] == "AssociationError" for e in cold_errors):
            report["hwsim_association_attempt"] = cases["cold_invite"]
            env.command("down")
            env.directory = directory / "veth-fallback"
            env.directory.mkdir()
            env.setup("veth")
            report["mode"] = env.mode
            cases["cold_invite"] = Case("cold_invite", env, tshark).run()
        for name in SCENARIOS[1:]:
            cases[name] = Case(name, env, tshark).run()
            if name == "iphone_stale_port_rst":
                negative = Case("no_dns_refresh", env, tshark).run()
                cases[name]["no_dns_refresh"] = negative
                cases[name]["passed"] &= negative["passed"]
                try:
                    cases[name]["golden"] = golden_reference(tshark)
                except Exception as error:
                    cases[name]["errors"].append({"stage": "golden_reference", "message": str(error)})
                    cases[name]["passed"] = False
    except (Exception, KeyboardInterrupt) as error:
        report["errors"].append({"type": type(error).__name__, "message": str(error)})
    finally:
        cleanup_errors = []
        try:
            env.command("down")
        except Exception as error:
            cleanup_errors.append(str(error))
        leftover = None
        try:
            output, _ = invoke(["ip", "netns", "list"])
            leftover = [line.split()[0] for line in output.splitlines() if line.strip()]
        except Exception as error:
            cleanup_errors.append(str(error))
        report["cleanup"] = {"leftover_netns": leftover, "errors": cleanup_errors,
                             "passed": not cleanup_errors and leftover == []}
        report["passed"] = (not report["errors"] and report["mode"] in ("hwsim", "veth")
                            and report["cleanup"]["passed"] and all(case["passed"] for case in cases.values()))
        write_report(out, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("auto", "hwsim", "veth"), default="auto")
    parser.add_argument("--out", type=Path, default=Path("out/l3-bench-report.json"))
    args = parser.parse_args(argv)
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        parser.error("run this suite as root in WSL2")
    if not (tshark := tshark_path()):
        parser.error("tshark is required to verify the saved captures")

    def interrupt(signum, _frame):
        # Keep cleanup responsive to one interrupt without allowing a second one to abort it.
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise KeyboardInterrupt(f"signal {signum}")

    signal.signal(signal.SIGINT, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    out = ROOT / args.out
    report = run_suite(args.mode, out, tshark)
    print(f"{out}: mode={report['mode']} passed={report['passed']}")
    for name, case in report["scenarios"].items():
        print(f"  {name}: passed={case['passed']}")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
