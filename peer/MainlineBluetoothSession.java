import io.github.hypercar.headunit.HeadUnitProfiles;
import io.github.hypercar.iap2.Iap2Csm;
import io.github.hypercar.iap2.Iap2LinkChannel;
import io.github.hypercar.iap2.Iap2LinkEngine;
import io.github.hypercar.iap2.Iap2NowPlaying;
import io.github.hypercar.iap2.Iap2SenderSession;
import kotlin.Unit;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import static io.github.hypercar.iap2.Iap2MessageIds.*;
import static io.github.hypercar.iap2.Iap2Messages.WIFI_PASSPHRASE;
import static io.github.hypercar.iap2.Iap2Messages.WIFI_SSID;

/** In-memory RFCOMM peer driven by control messages decoded by the mainline APP's link engines. */
public final class MainlineBluetoothSession implements Iap2LinkChannel {
    private static final String SSID = "DIRECT-test";
    private static final String PASSPHRASE = "password";
    private static final Iap2Csm CSM = Iap2Csm.INSTANCE;
    private static final List<Integer> BRING_UP = List.of(START_IDENTIFICATION, IDENTIFICATION_INFORMATION,
        IDENTIFICATION_ACCEPTED, MFI_REQUEST_CERTIFICATE, MFI_CERTIFICATE, MFI_REQUEST_CHALLENGE, MFI_RESPONSE,
        MFI_AUTHENTICATION_SUCCEEDED, WIRELESS_CARPLAY_UPDATE, DEVICE_UUID_UPDATE, DEVICE_LANGUAGE_UPDATE,
        DEVICE_TIME_UPDATE, DEVICE_INFORMATION_UPDATE, EA_OPEN_SESSION, REQUEST_ACCESSORY_WIFI_CONFIGURATION,
        ACCESSORY_WIFI_CONFIGURATION);

    private final Iap2LinkEngine phone = new Iap2LinkEngine();
    private final Iap2LinkEngine car = new Iap2LinkEngine();
    private final Iap2Csm.Parser sent = new Iap2Csm.Parser();
    private final Iap2Csm.Parser received = new Iap2Csm.Parser();
    private final ArrayDeque<byte[]> replies = new ArrayDeque<>();
    private final List<Integer> controls = new ArrayList<>();
    private final int[] counts = new int[4];
    private final byte[] identification;
    private final boolean validProof;
    private final KeyPair key;
    private long nowMillis;
    private boolean pendingCredentials;

    static int[] exchange(boolean validProof, Path identificationTsv) throws Exception {
        return run(validProof, identificationTsv).counts;
    }

    static void checkSample(Path identificationTsv) throws Exception {
        var session = run(true, identificationTsv);
        int stage = 0;
        for (int id : session.controls) {
            if (id == BRING_UP.get(stage)) stage++;
            if (stage == BRING_UP.size()) break;
        }
        if (stage != BRING_UP.size() || !Arrays.equals(session.counts, new int[]{1, 1, 1, 1})) {
            throw new IllegalStateException("Unexpected iAP2 bring-up: " + session.controls
                + ", counts=" + Arrays.toString(session.counts));
        }
    }

    private static MainlineBluetoothSession run(boolean validProof, Path identificationTsv) throws Exception {
        byte[] identification;
        try (var rows = Files.lines(identificationTsv, StandardCharsets.US_ASCII)) {
            var row = rows.map(line -> line.split("\t", 3))
                .filter(fields -> fields.length == 3 && fields[1].equals("2"))
                .findFirst().orElseThrow(() -> new IOException("Missing v2 identification in " + identificationTsv));
            identification = HexFormat.of().parseHex(row[2]);
        }
        var wire = new MainlineBluetoothSession(validProof, identification);
        var sender = new Iap2SenderSession(wire, line -> Unit.INSTANCE, MainlinePhonePeer.PHONE_MAC,
            "Lab Phone", endpoint -> {
                if (wire.pendingCredentials && SSID.equals(endpoint.getSsid())
                        && PASSPHRASE.equals(endpoint.getPassphrase())) {
                    wire.counts[3]++;
                    wire.pendingCredentials = false;
                }
                return Unit.INSTANCE;
            }, null, HeadUnitProfiles.INSTANCE.getBMW_ID85(), () -> wire.nowMillis * 1_000_000L,
            ignored -> Unit.INSTANCE, () -> Unit.INSTANCE, null, () -> false, () -> null,
            ignored -> Unit.INSTANCE, Iap2NowPlaying::new, true, () -> false,
            MainlinePhonePeer.PHONE_MAC, wire::isAlive, null);
        try {
            sender.run(10_000);
            return wire;
        } finally {
            wire.close();
        }
    }

    private MainlineBluetoothSession(boolean validProof, byte[] identification) throws GeneralSecurityException {
        this.validProof = validProof;
        this.identification = identification;
        var generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        key = generator.generateKeyPair();
        phone.start(nowMillis, false);
        car.start(nowMillis, false);
        transfer();
    }

    private void transfer() {
        for (int round = 0; round < 32; round++) {
            byte[] uplink = phone.takeOutput();
            byte[] downlink = car.takeOutput();
            if (uplink.length == 0 && downlink.length == 0) return;
            if (uplink.length > 0) car.feed(uplink, nowMillis);
            if (downlink.length > 0) phone.feed(downlink, nowMillis);
        }
        throw new IllegalStateException("iAP2 loopback did not settle");
    }

    private void reply(int message, byte[]... params) {
        var body = new ByteArrayOutputStream();
        for (byte[] param : params) body.writeBytes(param);
        replies.add(CSM.encode(message, body.toByteArray()));
    }

    private byte[] proof(Iap2Csm.Frame frame) {
        byte[] challenge = CSM.parseParams(frame.getBody()).stream()
            .filter(param -> param.getId() == 0).findFirst().orElseThrow().getValue();
        try {
            var signer = Signature.getInstance("NONEwithECDSAinP1363Format");
            signer.initSign(key.getPrivate());
            signer.update(challenge);
            byte[] proof = signer.sign();
            if (!validProof) proof[0] ^= 1;
            return proof;
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("Cannot sign the lab challenge", failure);
        }
    }

    private void onPhoneControl(Iap2Csm.Frame frame) {
        int id = frame.getMessageId();
        controls.add(id);
        switch (id) {
            case START_IDENTIFICATION -> reply(IDENTIFICATION_INFORMATION, identification);
            case IDENTIFICATION_ACCEPTED -> counts[0]++;
            // The certificate payload is the lab public key. Mainline does not parse or verify it.
            case MFI_REQUEST_CERTIFICATE -> reply(MFI_CERTIFICATE, CSM.param(0, key.getPublic().getEncoded()));
            case MFI_REQUEST_CHALLENGE -> reply(MFI_RESPONSE, CSM.param(0, proof(frame)));
            case MFI_AUTHENTICATION_SUCCEEDED -> counts[1]++;
            case EA_OPEN_SESSION -> {
                var protocol = CSM.parseParams(frame.getBody()).get(0);
                reply(EA_SESSION_STATUS, CSM.param(0, protocol.getValue()), CSM.u8(1, 0));
            }
            case REQUEST_ACCESSORY_WIFI_CONFIGURATION -> {
                counts[2]++;
                reply(START_HID);
                reply(START_POWER_UPDATES);
                reply(ACCESSORY_WIFI_CONFIGURATION, CSM.string(WIFI_SSID, SSID), CSM.string(WIFI_PASSPHRASE, PASSPHRASE));
            }
            default -> { }
        }
    }

    @Override public boolean awaitReady(long timeoutMillis) {
        return phone.getState() == Iap2LinkEngine.State.NORMAL && car.getState() == Iap2LinkEngine.State.NORMAL;
    }

    @Override public Integer peerMaxControlPayload() {
        var sync = phone.getPeerSynchronization();
        return sync == null ? null : sync.getMaxLength() - Iap2LinkEngine.HEADER_BYTES - 1;
    }

    @Override public boolean isAlive() { return !phone.isDead() && !car.isDead(); }
    @Override public String getCloseReason() { return null; }
    @Override public boolean isCancelled() { return false; }

    @Override public boolean sendControl(byte[] payload, boolean awaitAck) {
        if (!phone.sendControl(payload, nowMillis, awaitAck, null, null)) return false;
        transfer();
        for (var event = car.pollEvent(); event != null; event = car.pollEvent()) {
            if (event instanceof Iap2LinkEngine.Event.Control control) {
                sent.offer(control.getBytes()).forEach(this::onPhoneControl);
            }
        }
        return isAlive();
    }

    @Override public byte[] recvControl(long timeoutMillis) {
        byte[] payload = replies.pollFirst();
        if (payload == null) {
            nowMillis += timeoutMillis;
            phone.advanceTime(nowMillis);
            car.advanceTime(nowMillis);
            transfer();
            return null;
        }
        if (!car.sendControl(payload, nowMillis, true, null, null)) {
            throw new IllegalStateException("Accessory could not send iAP2 control data");
        }
        transfer();
        if (!(phone.pollEvent() instanceof Iap2LinkEngine.Event.Control control)) {
            throw new IllegalStateException("Phone link did not receive the accessory control frame");
        }
        for (var frame : received.offer(control.getBytes())) {
            int id = frame.getMessageId();
            controls.add(id);
            if (id == ACCESSORY_WIFI_CONFIGURATION) pendingCredentials = true;
        }
        return control.getBytes();
    }

    @Override public void close() {
        phone.feedEof();
        car.feedEof();
    }
}
