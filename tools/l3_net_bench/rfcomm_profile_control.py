"""Run the paired BMW identity-profile and independent control-invitation replays.

Requires the local HyperCarBridge debug classes, JDK 17 and TShark. The two
1D01 bodies and the DETECT exchange travel via an anonymous pipe and never enter
report files. The Java bridge lives here with its runner so the scenario can
run from a clean MGU checkout without a pre-existing out directory.
"""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


LAB = Path(__file__).resolve().parents[2]
ROOT = LAB.parent
sys.path.insert(0, str(LAB))
from mgu_lab.phone import _class_hashes, _mainline_dependencies


JAVA_SOURCE = r"""
import android.content.Context;
import android.net.Network;
import io.github.hypercar.headunit.HeadUnitProfiles;
import io.github.hypercar.iap2.Iap2Csm;
import io.github.hypercar.iap2.Iap2LinkChannel;
import io.github.hypercar.iap2.Iap2LinkEngine;
import io.github.hypercar.iap2.Iap2NowPlaying;
import io.github.hypercar.iap2.Iap2SenderSession;
import io.github.hypercar.net.CarPlayCtrlAdvertiser;
import io.github.hypercar.net.CtrlInvitationMailbox;
import kotlin.Unit;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.LockSupport;

import static io.github.hypercar.iap2.Iap2MessageIds.*;
import static io.github.hypercar.iap2.Iap2Messages.WIFI_PASSPHRASE;
import static io.github.hypercar.iap2.Iap2Messages.WIFI_SSID;

public final class RfcProfileReplay implements Iap2LinkChannel {
    private static final Iap2Csm CSM = Iap2Csm.INSTANCE;
    private static final String PHONE_MAC = "02:00:00:00:00:2A";
    private static final int CONTROL_PORT = 37663;
    private static final long INVITE_AT_MS = 500;
    private static final long CLOSE_AT_MS = 15105;
    private static final long REPLY_DELAY_MS = 35;
    private static final String SSID = "DIRECT-LAB";
    private static final String PASSPHRASE = "lab-fixture-only";

    private record Data(byte[] tx35, byte[] rx6, byte[] profileA, byte[] profileB) {}
    private record Reply(long time, byte[] control) {}
    private record AcceptedInvitation(int status, long receipt, long readResponseAtNanos) {}

    private static final class Control implements AutoCloseable {
        final CarPlayCtrlAdvertiser advertiser;
        final CtrlInvitationMailbox<Network> mailbox;
        final Method handler;
        final ServerSocket server;
        final AtomicInteger callbacks = new AtomicInteger();
        int accepts;

        @SuppressWarnings("unchecked")
        Control() throws Exception {
            advertiser = new CarPlayCtrlAdvertiser(new Context(), () -> PHONE_MAC,
                line -> Unit.INSTANCE, (event, attempt) -> Unit.INSTANCE,
                receipt -> { callbacks.incrementAndGet(); return Unit.INSTANCE; }, network -> Unit.INSTANCE);
            var field = CarPlayCtrlAdvertiser.class.getDeclaredField("mailbox");
            field.setAccessible(true);
            mailbox = (CtrlInvitationMailbox<Network>) field.get(advertiser);
            mailbox.bindNetwork(new Network(1));
            handler = CarPlayCtrlAdvertiser.class.getDeclaredMethod("handleClient", Socket.class, long.class,
                CtrlInvitationMailbox.Ticket.class);
            handler.setAccessible(true);
            server = new ServerSocket();
            server.setReuseAddress(false);
            server.bind(new InetSocketAddress("127.0.0.1", CONTROL_PORT), 2);
            server.setSoTimeout(4000);
        }

        AcceptedInvitation invite() throws Exception {
            int connection = ++accepts;
            var ticket = mailbox.ticket(null);
            var task = new FutureTask<Void>(() -> {
                try (Socket socket = server.accept()) {
                    handler.invoke(advertiser, socket, (long) connection, ticket);
                    return null;
                }
            });
            var thread = new Thread(task, "lab-only-control");
            thread.setDaemon(true);
            thread.start();
            long readResponseAtNanos;
            try (Socket client = new Socket(server.getInetAddress(), server.getLocalPort())) {
                client.setSoTimeout(4000);
                client.getOutputStream().write(("GET /ctrl-int/1/connect HTTP/1.1\r\n"
                    + "Host: localhost\r\nAirPlay-Receiver-Device-ID: 02:00:00:00:00:01\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
                var input = new BufferedReader(new InputStreamReader(client.getInputStream(), StandardCharsets.US_ASCII));
                require("HTTP/1.1 200 OK".equals(input.readLine()), "HTTP response");
                readResponseAtNanos = System.nanoTime();
                String header;
                do {
                    header = input.readLine();
                    require(header != null, "HTTP header completed");
                } while (!header.isEmpty());
            }
            task.get(5, TimeUnit.SECONDS);
            var invitation = mailbox.getLatest();
            require(invitation != null && invitation.getConnectionId() == connection, "actual invitation receipt");
            require(advertiser.beginAttempt(connection, invitation), "claim receipt");
            var claimed = mailbox.getLatest();
            require(claimed != null && claimed.getReceipt() == invitation.getReceipt()
                && mailbox.discard(claimed) && !mailbox.discard(claimed), "single receipt consumption");
            advertiser.endAttempt(connection);
            require(mailbox.getAttempt() == 0 && mailbox.getLatest() == null, "same mailbox ready for next link");
            return new AcceptedInvitation(200, invitation.getReceipt(), readResponseAtNanos);
        }

        @Override public void close() throws Exception { server.close(); }
    }

    private final Iap2LinkEngine phone = new Iap2LinkEngine();
    private final Iap2LinkEngine car = new Iap2LinkEngine();
    private final Iap2Csm.Parser sent = new Iap2Csm.Parser();
    private final Iap2Csm.Parser received = new Iap2Csm.Parser();
    private final ArrayDeque<Reply> replies = new ArrayDeque<>();
    private final Control http;
    private final long start;
    private final long wallStartNanos = System.nanoTime();
    private final long inviteAt;
    private final long closeAt;
    private final byte[] idBody;
    private boolean pace;
    private long now;
    private boolean alive = true;
    private int wait, wifiRequests, wifiReplies, endpointCount, identifyAccepted, aa05;
    private long wifiFirst = -1, getTime = -1, wifiFirstAtNanos = -1, waitAt = -1;
    private AcceptedInvitation invitation;
    private String observedProfile = "?";

    private RfcProfileReplay(Data data, Control http, long start, boolean profileB, long inviteDelay, long closeDelay) {
        this.http = http;
        this.start = start;
        this.now = start;
        inviteAt = inviteDelay < 0 ? -1 : start + inviteDelay;
        closeAt = start + closeDelay;
        idBody = profileB ? data.profileB : data.profileA;
        phone.start(now, false);
        car.start(now, false);
        byte[] tx = phone.takeOutput();
        byte[] accessory = car.takeOutput();
        require(tx.length == 35 && Arrays.equals(tx, data.tx35), "APP first output matches original 35B");
        require(data.rx6.length == 6 && Arrays.equals(Arrays.copyOf(accessory, 6), data.rx6),
            "common receiver first 6B");
        phone.feed(data.rx6, now);
        phone.feed(Arrays.copyOfRange(accessory, 6, accessory.length), now);
        car.feed(tx, now);
        transfer();
    }

    private void transfer() {
        for (int round = 0; round < 32; round++) {
            byte[] sent = phone.takeOutput();
            byte[] received = car.takeOutput();
            if (sent.length == 0 && received.length == 0) return;
            if (sent.length > 0) car.feed(sent, now);
            if (received.length > 0) phone.feed(received, now);
        }
        throw new IllegalStateException("link engines did not settle");
    }

    private void tick(long target) {
        if (inviteAt >= 0 && getTime < 0 && target >= inviteAt) {
            try {
                paceUntil(inviteAt);
                require(isAlive(), "RFCOMM still open at scheduled GET");
                invitation = http.invite();
                getTime = inviteAt;
            } catch (Exception failure) {
                throw new IllegalStateException("lab control invitation failed", failure);
            }
        }
        paceUntil(target);
        now = target;
        phone.advanceTime(now);
        car.advanceTime(now);
        transfer();
    }

    private void paceUntil(long virtualTime) {
        if (!pace) return;
        long targetNanos = wallStartNanos + (virtualTime - start) * 1_000_000L;
        for (long remaining = targetNanos - System.nanoTime(); remaining > 0;
            remaining = targetNanos - System.nanoTime()) {
            LockSupport.parkNanos(remaining);
            require(!Thread.currentThread().isInterrupted(), "paced replay interrupted");
        }
    }

    private void reply(int id, byte[]... params) {
        var body = new java.io.ByteArrayOutputStream();
        for (byte[] param : params) body.writeBytes(param);
        replies.add(new Reply(now + REPLY_DELAY_MS, CSM.encode(id, body.toByteArray())));
    }

    private void onPhoneControl(Iap2Csm.Frame packet) {
        switch (packet.getMessageId()) {
            case START_IDENTIFICATION -> reply(IDENTIFICATION_INFORMATION, idBody);
            case IDENTIFICATION_ACCEPTED -> identifyAccepted++;
            case MFI_REQUEST_CERTIFICATE -> reply(MFI_CERTIFICATE, CSM.param(0, new byte[32]));
            case MFI_REQUEST_CHALLENGE -> reply(MFI_RESPONSE, CSM.param(0, new byte[64]));
            case MFI_AUTHENTICATION_SUCCEEDED -> aa05++;
            // Hold EA status. Both inputs use the same fixed peer response policy.
            case REQUEST_ACCESSORY_WIFI_CONFIGURATION -> {
                wifiRequests++;
                if (wifiFirst < 0) {
                    wifiFirst = now;
                    wifiFirstAtNanos = System.nanoTime();
                }
                reply(START_HID);
                reply(START_POWER_UPDATES);
                reply(ACCESSORY_WIFI_CONFIGURATION, CSM.string(WIFI_SSID, SSID),
                    CSM.string(WIFI_PASSPHRASE, PASSPHRASE));
            }
            default -> { }
        }
    }

    @Override public boolean awaitReady(long timeoutMillis) {
        return phone.getState() == Iap2LinkEngine.State.NORMAL && car.getState() == Iap2LinkEngine.State.NORMAL;
    }
    @Override public Integer peerMaxControlPayload() { return phone.getPeerSynchronization().getMaxLength() - 10; }
    @Override public boolean isAlive() { return alive && !phone.isDead() && !car.isDead(); }
    @Override public boolean isCancelled() { return false; }
    @Override public String getCloseReason() { return alive ? null : "lab remote EOF"; }

    @Override public boolean sendControl(byte[] payload, boolean awaitAck) {
        if (!phone.sendControl(payload, now, awaitAck, null, null)) return false;
        transfer();
        for (var event = car.pollEvent(); event != null; event = car.pollEvent()) {
            if (event instanceof Iap2LinkEngine.Event.Control control) {
                sent.offer(control.getBytes()).forEach(this::onPhoneControl);
            }
        }
        return isAlive();
    }

    @Override public byte[] recvControl(long timeoutMillis) {
        Reply next = replies.peek();
        long target = Math.min(now + timeoutMillis, closeAt);
        if (next != null) target = Math.min(target, next.time);
        tick(target);
        if (target >= closeAt) {
            close();
            return null;
        }
        if (next == null || target < next.time) return null;
        replies.remove();
        require(car.sendControl(next.control, now, true, null, null), "accessory control send");
        transfer();
        for (var event = phone.pollEvent(); event != null; event = phone.pollEvent()) {
            if (event instanceof Iap2LinkEngine.Event.Control control) {
                for (var frame : received.offer(control.getBytes())) {
                    if (frame.getMessageId() == ACCESSORY_WIFI_CONFIGURATION) wifiReplies++;
                }
                return control.getBytes();
            }
        }
        throw new IllegalStateException("phone link did not receive accessory control");
    }

    @Override public void close() {
        alive = false;
        phone.feedEof();
        car.feedEof();
    }

    private static void require(boolean condition, String assertion) {
        if (!condition) throw new IllegalStateException(assertion);
    }

    private void run(String label, boolean profileB) throws Exception {
        int before = http.callbacks.get();
        var sender = new Iap2SenderSession(this, line -> {
            if (line.contains("档案=A")) observedProfile = "A";
            if (line.contains("档案=B")) observedProfile = "B";
            if (line.contains(" -> WAIT_CARPLAY_WINDOW")) {
                wait++;
                waitAt = now;
            }
            return Unit.INSTANCE;
        }, PHONE_MAC, "Lab Phone", endpoint -> {
            if (SSID.equals(endpoint.getSsid()) && PASSPHRASE.equals(endpoint.getPassphrase())) endpointCount++;
            return Unit.INSTANCE;
        }, null, HeadUnitProfiles.INSTANCE.getBMW_ID85(), () -> now * 1_000_000L,
            ignored -> Unit.INSTANCE, () -> Unit.INSTANCE, null, () -> false, () -> null,
            ignored -> Unit.INSTANCE, Iap2NowPlaying::new, true, () -> false, PHONE_MAC, this::isAlive, null);
        var endpoint = sender.run(90_000);
        boolean bringUpAlive = isAlive();
        sender.pumpIncomingForever();
        int callbackCount = http.callbacks.get() - before;
        require(identifyAccepted == 1 && aa05 == 1, "both real APP identification and compatibility response");
        require(observedProfile.equals(profileB ? "B" : "A"), "APP profile classification");
        require(wait == (profileB ? 0 : 1), "APP wait classification");
        require(wifiRequests == (profileB ? 1 : 0) && wifiReplies == wifiRequests
            && (profileB ? endpointCount > 0 && SSID.equals(endpoint.getSsid()) :
                endpointCount == 0 && endpoint.getSsid() == null), "APP Wi-Fi exchange and endpoint");
        require(bringUpAlive && !isAlive() && now == closeAt, "APP waits until injected remote close");
        boolean shouldInvite = inviteAt >= 0;
        require(callbackCount == (shouldInvite ? 1 : 0) && ((invitation != null) == shouldInvite), "mailbox callback count");
        require(!shouldInvite || !profileB || (getTime < wifiFirst && invitation.readResponseAtNanos < wifiFirstAtNanos),
            "HTTP response actually read before the first 5702 reached the peer");
        System.out.printf("LAB %s %s %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d %d%n", label, observedProfile, start, now,
            http.server.getLocalPort(), identifyAccepted, aa05, wait, wifiRequests, wifiReplies, endpointCount,
            callbackCount, invitation == null ? 0 : invitation.receipt, getTime, wifiFirst,
            invitation == null ? 0 : invitation.status,
            invitation == null ? -1 : invitation.readResponseAtNanos - wallStartNanos,
            wifiFirstAtNanos < 0 ? -1 : wifiFirstAtNanos - wallStartNanos,
            waitAt, System.nanoTime() - wallStartNanos);
    }

    public static void main(String[] args) throws Exception {
        var in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        var b64 = Base64.getDecoder();
        var input = new Data(b64.decode(in.readLine()), b64.decode(in.readLine()),
            b64.decode(in.readLine()), b64.decode(in.readLine()));
        try (var listener = new Control()) {
            for (boolean profileB : new boolean[]{false, true}) {
                for (boolean injectGet : new boolean[]{false, true}) {
                    new RfcProfileReplay(input, listener, 0, profileB, injectGet ? INVITE_AT_MS : -1, CLOSE_AT_MS)
                        .run(injectGet ? "get" : "no_get", profileB);
                }
            }
            for (int gap : new int[]{1, 222, 1000, 11044, 30000}) {
                new RfcProfileReplay(input, listener, 0, false, -1, CLOSE_AT_MS).run("gap_" + gap, false);
                new RfcProfileReplay(input, listener, CLOSE_AT_MS + gap, true, INVITE_AT_MS, CLOSE_AT_MS)
                    .run("gap_" + gap, true);
            }
            for (long inviteDelay : new long[]{-1, 20000}) {
                var replay = new RfcProfileReplay(input, listener, 0, false, inviteDelay, 25000);
                replay.pace = Arrays.asList(args).contains("--pace-long");
                replay.run(inviteDelay < 0 ? "a_long_no_get" : "a_long_late_get", false);
            }
        }
    }
}
"""


def frames(path, frame_numbers):
    fields = ["-T", "fields", "-e", "frame.number", "-e", "data.data"]
    display = " || ".join(f"frame.number == {frame}" for frame in frame_numbers)
    tshark = os.getenv("MGU_TSHARK", r"D:\Program Files\Wireshark\tshark.exe")
    output = subprocess.check_output([tshark, "-n", "-r", path, "-Y", display, *fields], text=True)
    return {int(number): bytes.fromhex(payload) for number, payload in
            (line.split("\t") for line in output.splitlines())}


def ident(data):
    """Strip the real iAP2 link header and CSM header, preserving the complete 0x1D01 TLV body."""
    assert len(data) == int.from_bytes(data[2:4], "big")
    assert int.from_bytes(data[11:13], "big") == len(data) - 10
    assert data[9:11] == b"\x40\x40" and data[13:15] == b"\x1d\x01"
    return data[15:-1]


def run(sample_root, app, output, pace_long):
    capture = sample_root / "bluetooth"
    old = frames(capture / "hci-461482.cfa", [61538, 61558, 61569, 63122, 63134, 63149])
    new = frames(capture / "hci-458010.cfa", [180, 200, 210])
    assert old[61538] == old[63122] == new[180] and len(new[180]) == 35
    assert old[61558] == old[63134] == new[200] and len(new[200]) == 6
    assert ident(old[61569]) == ident(new[210])
    inputs = [new[180], new[200], ident(old[63149]), ident(new[210])]
    assert [len(item) for item in inputs] == [35, 6, 559, 644]

    gradle = Path(os.getenv("GRADLE_USER_HOME", Path.home() / ".gradle"))
    cache = gradle / "caches/modules-2/files-2.1"
    java = Path(os.getenv("LAB_JDK", Path.home() / ".local/lib/jdk-17")) / "bin"
    debug = app / "app/build/tmp/kotlin-classes/debug"
    dependencies = [debug, debug.with_name("debugUnitTest"), app / "app/src/main/resources",
                    app / "app/src/test/resources", *_mainline_dependencies(cache)]
    with tempfile.TemporaryDirectory(prefix="mgu-rfc-profile-") as tmp:
        cp = os.pathsep.join(map(str, [tmp, *dependencies]))
        stubs = sorted((LAB / "peer/mainline_stubs").rglob("*.java"))
        replay_source = Path(tmp) / "RfcProfileReplay.java"
        replay_source.write_text(JAVA_SOURCE, encoding="utf-8")
        subprocess.run([java / "javac", "-encoding", "UTF-8", "-cp", cp, "-d", tmp,
                        replay_source, *stubs], check=True, cwd=tmp, timeout=45)
        java_cmd = [java / "java", "-cp", cp, "RfcProfileReplay"]
        if pace_long:
            java_cmd.append("--pace-long")
        process = subprocess.run(java_cmd,
                                 input=b"\n".join(map(base64.b64encode, inputs)) + b"\n", cwd=tmp,
                                 capture_output=True, timeout=70 if pace_long else 45)
        if process.returncode:
            raise RuntimeError(process.stderr.decode("utf-8", errors="replace"))
        lines = [line.split()[1:] for line in process.stdout.decode("utf-8").splitlines()
                 if line.startswith("LAB ")]
    fields = ("virtual_open_ms", "virtual_remote_close_ms", "loopback_port", "tx_1d02", "tx_aa05",
              "enter_wait_carplay_window", "tx_5702", "rx_5703", "synthetic_endpoint_callbacks",
              "http_invitation_callbacks", "mailbox_receipt", "virtual_http_get_ms", "virtual_first_5702_ms",
              "observed_http_status", "jvm_http_status_read_ns_since_open", "jvm_5702_received_ns_since_open",
              "virtual_wait_enter_ms", "jvm_elapsed_ns")
    results = [{"scenario": label, "profile_reported_by_app": profile,
                **dict(zip(fields, map(int, numbers), strict=True))} for label, profile, *numbers in lines]
    assert len(results) == 16
    assert {row["loopback_port"] for row in results} == {37663}
    receipts = [row["mailbox_receipt"] for row in results if row["mailbox_receipt"]]
    assert receipts == list(range(1, 9))
    for row in results:
        if row["observed_http_status"] and row["tx_5702"]:
            assert 0 < row["jvm_http_status_read_ns_since_open"] < row["jvm_5702_received_ns_since_open"]
    for negative, positive in zip(results[4:-2:2], results[5:-2:2], strict=True):
        assert negative["scenario"] == positive["scenario"]
        assert negative["loopback_port"] == positive["loopback_port"]
        gap = int(negative["scenario"].removeprefix("gap_"))
        assert positive["virtual_open_ms"] - negative["virtual_remote_close_ms"] == gap
    no_get, late_get = results[-2:]
    assert no_get["virtual_remote_close_ms"] - no_get["virtual_wait_enter_ms"] > 15000
    assert late_get["virtual_http_get_ms"] - late_get["virtual_wait_enter_ms"] > 15000
    assert late_get["observed_http_status"] == 200 and late_get["http_invitation_callbacks"] == 1
    if pace_long:
        assert no_get["jvm_elapsed_ns"] >= 25_000_000_000
        assert late_get["jvm_http_status_read_ns_since_open"] >= 20_000_000_000
        assert late_get["jvm_elapsed_ns"] >= 25_000_000_000
    manifest = {"git_head_at_execution": subprocess.check_output(
        ["git", "-C", str(app), "rev-parse", "HEAD"], text=True).strip(),
        "loaded_class_sha256": _class_hashes(dependencies),
        "build_dir": str(debug),
        "replay_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "captured_inputs": [{"bytes": len(item), "sha256": hashlib.sha256(item).hexdigest()}
                            for item in inputs],
        "capture_frames": {"rfcomm_tx35": ["461482:61538", "461482:63122", "458010:180"],
                           "rfcomm_rx6": ["461482:61558", "461482:63134", "458010:200"],
                           "profileA": "461482:63149", "profileB": ["461482:61569", "458010:210"]},
        "mode": "actual Kotlin LinkEngine, SenderSession and loopback control handler, with Android JVM stubs",
        "controls": {"default_get_schedule_from_open_virtual_ms": 500, "default_remote_close_virtual_ms": 15105,
                     "long_a_get_schedule_from_open_virtual_ms": 20000, "long_a_remote_close_virtual_ms": 25000,
                     "long_a_wall_clock_paced": pace_long,
                     "peer_link_after_detect": "same synthetic link engine for all cases",
                     "peer_mfi_and_wifi": "in-memory lab-generated, capture buffers never written",
                     "listener": "one 127.0.0.1:37663 listener and one mailbox throughout",
                     "earlier_and_later_connections": "separate link engines and virtual clock starts",
                     "tested_layer": "sender protocol wait/negotiation and control handler/mailbox only"},
        "results": results}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for row in results:
        print(row["scenario"], row["profile_reported_by_app"], "wait", row["enter_wait_carplay_window"],
              "GET", row["virtual_http_get_ms"], "5702", row["virtual_first_5702_ms"],
              "receipt", row["mailbox_receipt"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample-root", type=Path, default=ROOT / "sample_data/diag-20261202-223852")
    parser.add_argument("--app", type=Path, default=ROOT / "HyperCarBridge")
    parser.add_argument("--out", type=Path, default=LAB / "out/238-controls/rfcomm/results.json")
    parser.add_argument("--pace-long", action="store_true", help="pace the two long A runs against the JVM clock")
    args = parser.parse_args()
    sample = args.sample_root.resolve()
    output = args.out.resolve()
    protected = (sample, (ROOT / "sample_data").resolve(), (ROOT / "docs").resolve())
    if output.suffix.lower() != ".json" or any(output.is_relative_to(root) for root in protected):
        parser.error("--out must be a JSON report outside the original sample directories")
    run(sample, args.app.resolve(), output, args.pace_long)


if __name__ == "__main__":
    main()
