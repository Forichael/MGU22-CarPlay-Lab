import io.github.hypercar.headunit.HeadUnitProfiles;
import io.github.hypercar.iap2.Iap2Csm;
import io.github.hypercar.iap2.Iap2LinkChannel;
import io.github.hypercar.iap2.Iap2LinkEngine;
import io.github.hypercar.iap2.Iap2SenderSession;
import io.github.hypercar.iap2.TestMfi;
import kotlin.Unit;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HexFormat;

/** In-memory RFCOMM stream. Both sides use the compiled APP's framing engine. */
public final class BluetoothSession {
    private BluetoothSession() {}

    public static int[] exchange(boolean validProof, Path identificationTsv) throws Exception {
        byte[] identification;
        try (var rows = Files.lines(identificationTsv, StandardCharsets.US_ASCII)) {
            var row = rows.map(line -> line.split("\t", 3))
                .filter(fields -> fields.length == 3 && fields[1].equals("2"))
                .findFirst().orElseThrow(() -> new IOException("缺少 v2 识别样本"));
            identification = HexFormat.of().parseHex(row[2]);
        }

        // Only the accessory CSM fixture is private. The sender, link engines
        // and trust verifier below use their ordinary public JVM methods.
        var fixture = Class.forName("io.github.hypercar.iap2.Iap2BringupOrderTest$Link");
        var constructor = fixture.getDeclaredConstructor(boolean.class, boolean.class, boolean.class,
            boolean.class, boolean.class, boolean.class, Long.class, Integer.class, boolean.class,
            byte[].class, Integer.class);
        constructor.setAccessible(true);
        var accessory = (Iap2LinkChannel) constructor.newInstance(!validProof, false, false, true,
            false, false, null, null, false, identification, 2);
        var wire = new Wire(accessory);
        var sender = new Iap2SenderSession(wire, line -> Unit.INSTANCE, "02:00:00:00:00:2A",
            "Lab Phone", endpoint -> {
                if (wire.pendingCredentials && "DIRECT-test".equals(endpoint.getSsid())) {
                    wire.counts[3]++;
                    wire.pendingCredentials = false;
                }
                return Unit.INSTANCE;
            }, HeadUnitProfiles.INSTANCE.getBMW_ID85(), () -> wire.nowMillis * 1_000_000L,
            ignored -> Unit.INSTANCE, () -> Unit.INSTANCE, TestMfi.INSTANCE.getTrust(),
            () -> false, () -> null, true, null);
        try {
            sender.run(10_000);
            if (!validProof) throw new IllegalStateException("错误的实验签名通过了验证");
        } catch (Exception failure) {
            // Kotlin can throw a checked IOException without declaring it on its JVM signature.
            boolean signatureRejection = failure instanceof IOException
                && failure.getMessage() != null && failure.getMessage().startsWith("MFi signature:")
                && Arrays.stream(failure.getStackTrace()).anyMatch(frame ->
                    frame.getClassName().equals("io.github.hypercar.iap2.MfiAccessoryTrust")
                        && frame.getMethodName().startsWith("verifyDigest"));
            if (validProof || !signatureRejection) throw failure;
        } finally {
            wire.close();
        }
        return wire.counts;
    }

    private static final class Wire implements Iap2LinkChannel {
        final Iap2LinkEngine phone = new Iap2LinkEngine();
        final Iap2LinkEngine car = new Iap2LinkEngine();
        final Iap2LinkChannel accessory;
        final Iap2Csm.Parser sent = new Iap2Csm.Parser();
        final Iap2Csm.Parser received = new Iap2Csm.Parser();
        final int[] counts = new int[4];
        long nowMillis;
        boolean pendingCredentials;

        Wire(Iap2LinkChannel accessory) {
            this.accessory = accessory;
            phone.start(nowMillis, false);
            car.start(nowMillis, false);
            var phoneHello = phone.takeOutput();
            var carHello = car.takeOutput();
            verifyGreeting(phoneHello);
            verifyGreeting(carHello);
            car.feed(phoneHello, nowMillis);
            phone.feed(carHello, nowMillis);
            transfer();
            if (!awaitReady(0) || negotiatedControlVersion() != 2)
                throw new IllegalStateException("iAP2 链路未实际协商到无线控制 v2");
        }

        private static void verifyGreeting(byte[] data) {
            byte[] marker = Iap2LinkEngine.Companion.getMARKER();
            if (data.length < marker.length + Iap2LinkEngine.HEADER_BYTES
                    || !Arrays.equals(data, 0, marker.length, marker, 0, marker.length)
                    || data[marker.length] != (byte) 0xff || data[marker.length + 1] != 0x5a
                    || data[marker.length + 4] != (byte) 0x80)
                throw new IllegalStateException("链路未发出 DETECT 和 SYN");
        }

        private void transfer() {
            for (int round = 0; round < 32; round++) {
                var uplink = phone.takeOutput();
                var downlink = car.takeOutput();
                if (uplink.length == 0 && downlink.length == 0) return;
                if (uplink.length > 0) car.feed(uplink, nowMillis);
                if (downlink.length > 0) phone.feed(downlink, nowMillis);
            }
            throw new IllegalStateException("iAP2 链路循环未收敛");
        }

        @Override public boolean awaitReady(long timeoutMillis) {
            return phone.getState() == Iap2LinkEngine.State.NORMAL
                && car.getState() == Iap2LinkEngine.State.NORMAL;
        }
        @Override public Integer negotiatedControlVersion() {
            var descriptor = phone.negotiatedControl$app_debug();
            return descriptor == null ? null : descriptor.getVersion();
        }
        @Override public Integer peerMaxControlPayload() {
            return phone.getPeerSynchronization().getMaxLength() - Iap2LinkEngine.HEADER_BYTES - 1;
        }
        @Override public boolean isAlive() { return !phone.isDead() && !car.isDead(); }
        @Override public String getCloseReason() { return null; }
        @Override public boolean isCancelled() { return false; }

        @Override public boolean sendControl(byte[] payload, boolean awaitAck) {
            if (!phone.sendControl(payload, nowMillis, awaitAck)) return false;
            transfer();
            var event = car.pollEvent();
            if (!(event instanceof Iap2LinkEngine.Event.Control control)) return false;
            for (var frame : sent.offer(control.getBytes())) {
                switch (frame.getMessageId()) {
                    case 0x1d02 -> counts[0]++;
                    case 0xaa05 -> counts[1]++;
                    case 0x5702 -> counts[2]++;
                    default -> { }
                }
            }
            return accessory.sendControl(control.getBytes(), awaitAck);
        }

        @Override public byte[] recvControl(long timeoutMillis) {
            byte[] payload = accessory.recvControl(timeoutMillis);
            if (payload == null) {
                nowMillis += timeoutMillis;
                return null;
            }
            if (!car.sendControl(payload, nowMillis, true))
                throw new IllegalStateException("模拟附件无法发送控制消息");
            transfer();
            var event = phone.pollEvent();
            if (!(event instanceof Iap2LinkEngine.Event.Control control))
                throw new IllegalStateException("手机链路未收到附件控制消息");
            for (var frame : received.offer(control.getBytes())) {
                if (frame.getMessageId() == 0x5703) pendingCredentials = true;
            }
            return control.getBytes();
        }
        @Override public void close() {
            accessory.close();
            phone.feedEof();
            car.feedEof();
        }
    }
}
