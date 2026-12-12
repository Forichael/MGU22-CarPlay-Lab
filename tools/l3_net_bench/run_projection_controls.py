#!/usr/bin/env python3
"""Run the mainline Rust CarPlay engine against an isolated TCP receiver in WSL."""

import argparse
import asyncio
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time


RUST_FIXTURE = r"""
#[cfg(test)]
mod projection_controls_fixture {
    use super::*;
    use std::{net::ToSocketAddrs, sync::{Arc, Mutex}, time::Duration};
    use tokio::{net::{TcpStream, UdpSocket}, sync::mpsc};

    struct LocalSockets;

    impl airplay::SocketProvider for LocalSockets {
        fn open_tcp(&self, host: &str, port: u16, timeout_ms: u32) -> Option<TcpStream> {
            let address = (host, port).to_socket_addrs().ok()?.next()?;
            let stream = std::net::TcpStream::connect_timeout(&address, Duration::from_millis(timeout_ms.into())).ok()?;
            stream.set_nonblocking(true).ok()?;
            TcpStream::from_std(stream).ok()
        }
        fn open_udp(&self, _: &str, _: u16) -> Option<UdpSocket> { None }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_and_reenter() {
        let target = std::env::var("LAB_PROJECTION_HU").unwrap();
        let identity = std::env::var("LAB_PROJECTION_IDENTITY").unwrap();
        let expect_hmi = std::env::var("LAB_PROJECTION_HMI").unwrap() == "1";
        let expect_ae02 = std::env::var("LAB_PROJECTION_AE02").unwrap() == "1";
        for generation in 1..=2 {
            let context = callback_context::CallbackContext::new(generation, Mutex::new(Vec::<String>::new()));
            let shutdown = Arc::new(shutdown::EngineShutdown::new());
            let (source, receivers) = media_queue::channel();
            let (touch_tx, _touch_rx) = mpsc::unbounded_channel();
            let (key_tx, mut key_rx) = mpsc::unbounded_channel();
            let cfg: engine::EngineConfig = serde_json::from_value(serde_json::json!({
                "device_id": "02:00:00:00:00:01", "identity_path": identity,
                "car_ip": target, "airplay_port": 7000, "width": 2736, "height": 800,
                "enable_audio": false, "keep_alive_stats": true, "screen_resource_lifecycle": false
            })).unwrap();
            let socket = TcpStream::connect((target.as_str(), 7000)).await.unwrap();
            let completion = shutdown::CompletionGuard(shutdown.clone());
            let mut engine = tokio::spawn(callback_context::scope(Some(context.clone()), async move {
                let _completion = completion;
                let _source = source;
                engine::run_engine(
                    cfg, socket, Arc::new(LocalSockets), touch_tx, key_tx, receivers,
                    _completion.0.clone(), Arc::new(parking_lot::Mutex::new((2736, 800)))
                ).await
            }));
            let logs = context.target::<Mutex<Vec<String>>>().unwrap();
            let ended = async {
                loop {
                    if logs.lock().unwrap().iter().any(|line| line.contains("state:ended:事件通道关闭")) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(3)).await;
                }
            };
            // Stand in for Android's ended -> disconnect(userInitiated=false) callback boundary.
            // The production core emits the state only after its actual event reader reaches EOF.
            tokio::select! {
                r = &mut engine => panic!("premature engine exit: {r:?}\n{:?}", logs.lock().unwrap()),
                r = tokio::time::timeout(Duration::from_secs(40), ended) => r.unwrap(),
            }
            shutdown.request(false);
            let engine_result = tokio::time::timeout(Duration::from_secs(3), engine).await.unwrap().unwrap();
            assert!(shutdown.wait_done(Duration::from_secs(1)));
            let lines = logs.lock().unwrap();
            for line in lines.iter() { println!("{line}"); }
            engine_result.unwrap();
            assert_eq!(lines.iter().filter(|line| line.contains(" 对端 EOF，")).count(), 2);
            assert_eq!(lines.iter().filter(|line| line.contains("state:ended:")).count(), 1);
            assert_eq!(lines.iter().filter(|line| line.contains("state:stopping:")).count(), 1);
            assert_eq!(lines.iter().filter(|line| line.contains("跳过 TEARDOWN")).count(), 1);
            let starts: Vec<_> = lines.iter().filter_map(|line| line.split_once(":iap2-start:").map(|(_, id)| id)).collect();
            let stops: Vec<_> = lines.iter().filter_map(|line| line.split_once(":iap2-stop:").map(|(_, id)| id)).collect();
            assert_eq!(starts.len(), 1);
            assert!((1..=2).contains(&stops.len()) && stops.iter().all(|id| *id == starts[0]));
            assert_eq!(lines.iter().filter(|line| line.contains("\"message_id\":44546")).count(),
                usize::from(generation == 1 && expect_ae02));
            if generation == 1 && expect_hmi {
                assert_eq!(key_rx.try_recv().unwrap().0, 0x30010);
            }
            assert!(key_rx.try_recv().is_err());
            println!("LAB_PROJECTION_COMPLETE generation={generation} eof=2 ended=1 cleanup=1 iap2_stop_callbacks={}", stops.len());
        }
    }
}
"""

PORTS = (7000, 6030, 5001)
CASES = {
    "no_hmi_open": (False, False, False),
    "hmi_open": (True, False, False),
    "no_hmi_close": (False, True, False),
    "hmi_close": (True, True, False),
    "ae02_open": (False, False, True),
    "ae02_close": (False, True, True),
    "hmi_ae02_close": (True, True, True),
}
TEST_IDENTITY = "f0000000-0000-4000-8000-000000000001 " \
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60\n"


def plist(value):
    return plistlib.dumps(value, fmt=plistlib.FMT_BINARY)


async def read_message(reader):
    try:
        header = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError as error:
        if not error.partial:
            return None
        raise
    first, *lines = header[:-4].decode("ascii").split("\r\n")
    headers = {k.lower(): v.strip() for k, v in (line.split(":", 1) for line in lines)}
    return first, headers, await reader.readexactly(int(headers.get("content-length", "0")))


async def send_message(writer, first, cseq, payload=b""):
    header = f"{first}\r\nCSeq: {cseq}\r\nContent-Length: {len(payload)}\r\n\r\n"
    writer.write(header.encode("ascii") + payload)
    await writer.drain()


async def serve_control(reader, writer, observed):
    while request := await read_message(reader):
        first, headers, body = request
        method, path, _ = first.split(" ")
        status, payload = "200 OK", b""
        if path == "/info":
            payload = plist({"displays": [{"uuid": "bench-display", "widthPixels": 2736,
                                           "heightPixels": 800}], "name": "Offline Receiver"})
        elif path == "/pair-setup":
            status = "501 Not Implemented"
        elif method == "SETUP":
            if path == "/setup":
                payload = plist({"eventPort": 5001})
            else:
                assert plistlib.loads(body)["streams"][0]["type"] == 110
                payload = plist({"streams": [{"type": 110, "dataPort": 6030}]})
        elif path == "/feedback":
            observed["feedback"] += 1
        elif path == "/command":
            command = plistlib.loads(body)
            assert command["type"] == "modesChanged", command["type"]
            observed["modes"].append(command["params"]["resources"])
        else:
            assert method == "RECORD", first
            observed["record"] += 1
        if not observed["control_fin"]:
            await send_message(writer, f"RTSP/1.0 {status}", headers["cseq"], payload)


async def send_event(reader, writer, cseq, command):
    await send_message(writer, "POST /command RTSP/1.0", cseq, plist(command))
    first, headers, payload = await asyncio.wait_for(read_message(reader), 3)
    assert first == "RTSP/1.0 200 OK" and headers["cseq"] == str(cseq)
    return plistlib.loads(payload) if payload else None


def ae02_frame():
    csm = bytes.fromhex("40400006ae02")
    csm += bytes([-sum(csm) % 256])
    header = bytes.fromhex("ff5a001040030201")
    return header + bytes([-sum(header) % 256]) + csm


async def read_screen(reader, observed):
    while data := await reader.read(65536):
        observed["screen_bytes"] += len(data)


async def wait_for(predicate, seconds=4):
    async with asyncio.timeout(seconds):
        while not predicate():
            await asyncio.sleep(0.01)


async def exercise_generation(queues, hmi, early_close, ae02):
    observed = {"record": 0, "feedback": 0, "modes": [], "screen_bytes": 0, "control_fin": False}
    control_rx, control_tx = await asyncio.wait_for(queues[7000].get(), 5)
    control_task = asyncio.create_task(serve_control(control_rx, control_tx, observed))
    event_rx, event_tx = await asyncio.wait_for(queues[5001].get(), 5)
    screen_rx, screen_tx = await asyncio.wait_for(queues[6030].get(), 5)
    screen_task = asyncio.create_task(read_screen(screen_rx, observed))
    await wait_for(lambda: observed["record"] == 1 and observed["feedback"] >= 1)

    # Every generation first probes the event socket. Only the selected case sends HMI or AE02.
    await send_event(event_rx, event_tx, 801, {"type": "setNightMode", "params": {"nightMode": False}})
    if hmi:
        take = {"resourceID": 1, "transferType": 1, "transferPriority": 500,
                "takeConstraint": 500, "borrowConstraint": 100}
        reply = await send_event(event_rx, event_tx, 802, {
            "type": "changeModes", "params": {"reasonStr": "bench", "resources": [take]},
        })
        assert reply["status"] == 0
        await send_event(event_rx, event_tx, 803, {
            "type": "changeUIContext", "params": {"url": "mobilephone:"},
        })
        await wait_for(lambda: len(observed["modes"]) >= 2)
        assert observed["modes"][-1][0]["entity"] == 2
    if ae02 and not early_close:
        await send_event(event_rx, event_tx, 804, {
            "type": "iAPSendMessage", "params": {"data": ae02_frame()},
        })

    start = time.monotonic()
    start_feedback, start_screen_bytes = observed["feedback"], observed["screen_bytes"]
    await asyncio.sleep(1.35 if early_close else 26.0)
    await send_event(event_rx, event_tx, 805, {"type": "setNightMode", "params": {"nightMode": False}})
    assert not control_task.done() and not screen_task.done()
    observed["observation_s"] = round(time.monotonic() - start, 6)
    observed["feedback_in_window"] = observed["feedback"] - start_feedback
    observed["screen_bytes_in_window"] = observed["screen_bytes"] - start_screen_bytes
    assert observed["feedback_in_window"] >= (1 if early_close else 24)
    assert observed["screen_bytes_in_window"] > 0
    if not early_close:
        assert observed["observation_s"] > 25
    if ae02 and early_close:
        await send_event(event_rx, event_tx, 804, {
            "type": "iAPSendMessage", "params": {"data": ae02_frame()},
        })
    if early_close:
        # Match the 237 short round's 46.096 ms from the outside 200 to 7000 FIN.
        await asyncio.sleep(0.046096)

    observed["phone_ports"] = {
        str(port): writer.get_extra_info("peername")[1]
        for port, writer in zip(PORTS, (control_tx, screen_tx, event_tx))
    }
    observed["control_fin"] = True
    control_tx.write_eof()
    await asyncio.sleep(0.001)
    screen_tx.write_eof()
    await asyncio.sleep(0.015)
    event_tx.write_eof()
    await asyncio.wait_for(asyncio.gather(control_task, screen_task, event_rx.read()), 4)
    for writer in (control_tx, screen_tx, event_tx):
        writer.close()
        await writer.wait_closed()
    return observed


async def run_case(name, hu, hmi, early_close, ae02, executable, out):
    queues = {port: asyncio.Queue() for port in PORTS}
    servers = [
        await asyncio.start_server(lambda reader, writer, queue=queue: queue.put_nowait((reader, writer)),
                                   hu, port)
        for port, queue in queues.items()
    ]
    identity = out / f"{name}.identity"
    # RFC 8032 test vector 1. The synthetic receiver advertises no pairing support.
    identity.write_text(TEST_IDENTITY)
    log_path = out / f"{name}.log"
    with log_path.open("wb") as log:
        env = dict(os.environ, LAB_PROJECTION_HU=hu, LAB_PROJECTION_HMI=str(int(hmi)),
                   LAB_PROJECTION_AE02=str(int(ae02)), LAB_PROJECTION_IDENTITY=str(identity))
        child = await asyncio.create_subprocess_exec(
            executable, "projection_controls_fixture::run_and_reenter", "--exact", "--nocapture",
            env=env, stdout=log, stderr=asyncio.subprocess.STDOUT,
        )
        try:
            rows = [await exercise_generation(queues, hmi, early_close, ae02),
                    await exercise_generation(queues, False, True, False)]
            assert await asyncio.wait_for(child.wait(), 4) == 0, name
        except Exception as error:
            raise RuntimeError(f"{name}: see {name}.log") from error
        finally:
            if child.returncode is None:
                child.kill()
                await child.wait()
            for server in servers:
                server.close()
                await server.wait_closed()
    complete = [line.split()[1:] for line in log_path.read_text().splitlines()
                if line.startswith("LAB_PROJECTION_COMPLETE ")]
    assert len(complete) == len(rows)
    for row, fields in zip(rows, complete):
        row["phone_core"] = {key: int(value) for key, value in (field.split("=") for field in fields)}
    return {"hu": hu, "hmi": hmi, "early_close": early_close, "ae02": ae02, "generations": rows}


async def run_cases(executable, out):
    jobs = [run_case(name, f"127.0.1.{i}", *options, executable, out)
            for i, (name, options) in enumerate(CASES.items(), 1)]
    results = await asyncio.gather(*jobs, return_exceptions=True)
    errors = [item for item in results if isinstance(item, Exception)]
    if errors:
        raise ExceptionGroup("projection case failures", errors)
    return dict(zip(CASES, results))


def verify_capture(pcap, rows):
    fields = ("frame.number", "frame.time_epoch", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport",
              "tcp.flags.fin", "tcp.flags.reset", "tcp.payload")
    decoded = subprocess.check_output(
        ["tshark", "-n", "-r", str(pcap),
         "-T", "fields", *[item for field in fields for item in ("-e", field)]],
        text=True,
    )
    packets = [row.split("\t") for row in decoded.splitlines()]
    for row in packets:
        row[6:8] = [value.lower() in ("1", "true") for value in row[6:8]]
    for scenario in rows.values():
        hu = scenario["hu"]
        for generation in scenario["generations"]:
            first_fin = []
            for server_port, client_port in generation["phone_ports"].items():
                client_port = str(client_port)
                flow = [row for row in packets if (row[2:4] == [hu, server_port] and row[5] == client_port)
                        or (row[4:6] == [hu, server_port] and row[3] == client_port)]
                closing = [row for row in flow if any(row[6:8])]
                assert len(closing) == 2 and all(row[6:8] == [True, False] for row in closing), (
                    hu, server_port, client_port, generation["phone_core"]["generation"], closing,
                )
                assert closing[0][2] == hu, closing
                first_fin.append({"port": int(server_port), "frame": int(closing[0][0]), "epoch": closing[0][1],
                                  "phone_fin_frame": int(closing[1][0])})
                if server_port == "5001" and scenario["ae02"] and generation["phone_core"]["generation"] == 1:
                    exchange = [row for row in flow if
                                b"\r\ncseq: 804\r\n" in bytes.fromhex(row[8].replace(":", "")).lower()]
                    assert len(exchange) == 2 and exchange[0][2] == hu and exchange[1][4] == hu, exchange
                    assert bytes.fromhex(exchange[1][8].replace(":", "")).startswith(b"RTSP/1.0 200")
                    generation["ae02_frames"] = {"request": int(exchange[0][0]), "200": int(exchange[1][0])}
                    delay_ms = (float(first_fin[0]["epoch"]) - float(exchange[1][1])) * 1000
                    generation["ae02_200_to_control_fin_ms"] = round(delay_ms, 3)
                    if scenario["early_close"]:
                        assert 40.0 <= delay_ms <= 100.0, delay_ms
            assert [row["port"] for row in sorted(first_fin, key=lambda row: row["frame"])] == list(PORTS)
            generation["first_fin"] = first_fin
    return len(packets)


def isolated_run(executable, out):
    namespace = f"mgu238-proj-{os.getpid()}"
    command = ["ip", "netns", "exec", namespace]
    subprocess.run(["ip", "netns", "add", namespace], check=True)
    try:
        subprocess.run([*command, "ip", "link", "set", "lo", "up"], check=True)
        pcap = out / "projection.pcap"
        log_path = out / "tcpdump.log"
        with tempfile.TemporaryDirectory(prefix="mgu238-projection-") as temp:
            local_pcap = Path(temp) / "projection.pcap"
            with log_path.open("wb") as log:
                capture = subprocess.Popen(
                    [*command, "tcpdump", "--immediate-mode", "-B", "32768", "-i", "lo", "-s", "0", "-w", str(local_pcap),
                     "tcp port 7000 or tcp port 6030 or tcp port 5001"], stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 4
                    while "listening on" not in log_path.read_text():
                        if capture.poll() is not None or time.monotonic() > deadline:
                            raise RuntimeError("tcpdump did not become ready")
                        time.sleep(0.01)
                    result = subprocess.check_output(
                        [*command, sys.executable, str(Path(__file__).resolve()), "--inside",
                         str(executable), "--out", str(out)], text=True, timeout=60)
                    time.sleep(0.25)  # Let libpcap drain the final FIN/ACK before SIGINT.
                finally:
                    if capture.poll() is None:
                        capture.send_signal(signal.SIGINT)
                        capture.wait(timeout=4)
                    if local_pcap.is_file():
                        shutil.copy2(local_pcap, pcap)
        capture_text = log_path.read_text()
        captured = int(re.search(r"^(\d+) packets captured$", capture_text, re.M)[1])
        dropped = int(re.search(r"^(\d+) packets dropped by kernel$", capture_text, re.M)[1])
        assert captured > 0 and dropped == 0, capture_text
        rows = json.loads(result)
        assert verify_capture(pcap, rows) == captured, capture_text
        return {"frames": captured, "kernel_drops": dropped}, rows
    finally:
        subprocess.run(["ip", "netns", "del", namespace], check=True)


def build_phone(app, out):
    rust = app / "rust-core"
    scratch = out / "scratch"
    shutil.copytree(rust / "src", scratch / "src", dirs_exist_ok=True)
    shutil.copytree(rust / "testdata", scratch / "testdata", dirs_exist_ok=True)
    host = scratch / "host-tests"
    shutil.copytree(rust / "host-tests" / "src", host / "src", dirs_exist_ok=True)
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy2(rust / "host-tests" / name, host / name)
    lib = host / "src" / "lib.rs"
    old = 'pub fn emit_state(_state: &str, _detail: &str) {}'
    host_src = lib.read_text()
    assert host_src.count(old) == 1
    lib.write_text(host_src.replace(old, 'pub fn emit_state(state: &str, detail: &str) { record_callback(&format!("state:{state}:{detail}")); }') + RUST_FIXTURE)
    env = dict(os.environ, CARGO_TARGET_DIR=str(out.parent / "cargo-target-projection"))
    command = ["cargo", "test", "--offline", "--locked", "--no-run", "--manifest-path",
               str(host / "Cargo.toml"), "--message-format", "json-render-diagnostics"]
    with (out / "cargo.log").open("w") as log:
        job = subprocess.run(command, env=env, stdout=subprocess.PIPE, stderr=log, text=True)
        log.write(job.stdout)
    job.check_returncode()
    return next(Path(item["executable"]) for item in map(json.loads, job.stdout.splitlines())
                if item.get("reason") == "compiler-artifact" and item.get("executable"))


def report(out, source, capture, rows):
    result = {"passed": True, "source": source, "capture": capture, "cases": rows}
    (out / "projection.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(f"projection: {len(rows)} cases, {sum(len(row['generations']) for row in rows.values())} generations, capture assertions passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", type=Path, default=Path(__file__).resolve().parents[3] / "AnyCar")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--inside", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    out = args.out.resolve()
    if args.inside:
        print(json.dumps(asyncio.run(run_cases(args.inside, out))))
        return
    app = args.app.resolve()
    source = subprocess.check_output(
        ["git", "-c", f"safe.directory={app}", "-C", str(app), "rev-parse", "HEAD"], text=True,
    ).strip()
    # Require a new directory so earlier run evidence survives intact.
    out.mkdir(parents=True)
    executable = build_phone(app, out)
    capture, rows = isolated_run(executable, out)
    report(out, source, capture, rows)


if __name__ == "__main__":
    main()
