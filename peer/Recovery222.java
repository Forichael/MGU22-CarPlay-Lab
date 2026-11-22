import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.content.Context;
import android.content.Intent;
import android.net.Network;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.PowerManager;
import android.os.SystemClock;
import io.github.hypercar.autowake.BmwReturnRecovery;
import io.github.hypercar.autowake.BmwReturnRecovery.Transport;
import io.github.hypercar.autowake.CarCompanionWake;
import io.github.hypercar.settings.SettingsStore;
import java.util.ArrayList;
import java.util.List;
import kotlin.Unit;
import kotlinx.coroutines.CoroutineScopeKt;
import kotlinx.coroutines.test.TestCoroutineDispatchersKt;
import kotlinx.coroutines.test.TestCoroutineScheduler;

/** Production coordinator and coroutine continuations driven through their public callbacks. */
public final class Recovery222 {
    private final Context context = new Context();
    private final WifiManager wifi = new WifiManager();
    private final BluetoothManager bluetooth = new BluetoothManager();
    private final TestCoroutineScheduler time = new TestCoroutineScheduler();
    private final List<String> logs = new ArrayList<>();
    private final String target, ssid, bssid;
    private final long awayMs, scanAgeMs;
    private final long networkAfterScan, aclUpAfterScan, aclDownAfterScan;
    private final Network oldNetwork, newNetwork;
    private final BmwReturnRecovery recovery;
    private Transport transport = Transport.READY;
    private boolean selected = true, inbound = false, networkValid = true;
    private int validated;

    Recovery222(String[] args) {
        target = args[0];
        ssid = args[1];
        bssid = args[2];
        oldNetwork = new Network(Long.parseLong(args[3]));
        newNetwork = new Network(Long.parseLong(args[4]));
        awayMs = Long.parseLong(args[5]);
        scanAgeMs = Long.parseLong(args[6]);
        networkAfterScan = Long.parseLong(args[7]);
        aclUpAfterScan = Long.parseLong(args[8]);
        aclDownAfterScan = Long.parseLong(args[9]);
        SystemClock.clock = () -> 100_000 + time.getCurrentTime();
        SettingsStore.INSTANCE.bssid = bssid;
        SettingsStore.INSTANCE.ssid = ssid;
        CarCompanionWake.INSTANCE.bonded = true;
        CarCompanionWake.INSTANCE.associated = true;
        context.services.put(BluetoothManager.class, bluetooth);
        context.services.put(WifiManager.class, wifi);
        context.services.put(PowerManager.class, new PowerManager());
        var dispatcher = TestCoroutineDispatchersKt.StandardTestDispatcher(time, "recovery222");
        recovery = new BmwReturnRecovery(CoroutineScopeKt.CoroutineScope(dispatcher),
            () -> selected ? target : null, () -> transport,
            (ctx, handle, mac, continuation) -> { validated++; return networkValid; },
            message -> { logs.add(message); return Unit.INSTANCE; },
            (mac, since) -> inbound, (ctx, mac, row, reserve, continuation) -> null);
    }

    void advance(long millis) {
        time.advanceTimeBy(millis);
        time.runCurrent();
    }

    void broadcast() {
        if (context.receiver != null) {
            context.receiver.onReceive(context, new Intent("android.net.wifi.SCAN_RESULTS"));
        }
        time.runCurrent();
    }

    void scan(String observedBssid, long ageMs) {
        wifi.rows = List.of(new ScanResult(ssid, observedBssid, (SystemClock.elapsedRealtime() - ageMs) * 1000));
        broadcast();
        if (wifi.callback != null) wifi.callback.onScanResultsAvailable();
        time.runCurrent();
    }

    void run(String name, int sdk, int expectedSdp, int expectedProfiles) {
        Build.VERSION.SDK_INT = sdk;
        if (name.equals("auto_off_selected_null")) selected = false;
        if (name.equals("listeners_wait")) transport = Transport.WAIT;
        if (name.equals("peer_transport")) transport = Transport.PEER;
        if (name.equals("inbound_seen")) inbound = true;
        if (name.equals("not_bonded")) CarCompanionWake.INSTANCE.bonded = false;
        if (name.equals("no_association_sdk36") || name.equals("no_association_sdk37")) CarCompanionWake.INSTANCE.associated = false;
        if (name.equals("no_connect_permission")) context.btConnect = false;
        if (name.equals("untrusted_network")) networkValid = false;
        BluetoothDevice device = bluetooth.adapter.device;
        if (name.equals("platform_declines_and_duplicate")) device.accept = false;

        recovery.configure(context);
        recovery.authenticatedNetwork(context, target, oldNetwork);
        recovery.acl(target, false);
        advance(1000);
        recovery.lost(oldNetwork);
        advance(awayMs);
        long delivered = SystemClock.elapsedRealtime();
        boolean ssidOnly = name.startsWith("ssid_only");
        if (!name.equals("network_only")) scan(ssidOnly ? "02:10:20:30:40:50" : bssid,
            name.equals("stale_scan") ? 13_000 : scanAgeMs);
        advance(networkAfterScan);
        boolean hasNetwork = !name.equals("ssid_only_before_wifi");
        if (hasNetwork) recovery.network(context, target, newNetwork);
        if (name.equals("no_location_at_submit")) context.fine = false;
        if (name.equals("stop_during_delay")) recovery.stop();
        if (name.equals("auto_off_during_delay")) selected = false;
        if (name.equals("peer_during_delay")) recovery.peer();
        if (name.equals("sdk36_field")) {
            advance(aclUpAfterScan - networkAfterScan);
            recovery.acl(target, true);
            advance(aclDownAfterScan - aclUpAfterScan);
            recovery.acl(target, false);
        }
        time.advanceUntilIdle();
        int afterFirst = device.sdp + device.profiles;
        // A duplicate delivered sample, then a genuinely newer scan from the same visit.
        if (!name.equals("stop_during_delay")) {
            if (!name.equals("network_only")) {
                broadcast();
                scan(ssidOnly ? "02:10:20:30:40:50" : bssid, name.equals("stale_scan") ? 13_000 : 0);
            }
            if (hasNetwork) recovery.network(context, target, newNetwork);
            recovery.acl(target, true);
            recovery.acl(target, false);
            time.advanceUntilIdle();
        }
        if (device.sdp != expectedSdp || device.profiles != expectedProfiles ||
                afterFirst != expectedSdp + expectedProfiles ||
                (expectedSdp + expectedProfiles > 0 && !target.equals(device.address))) {
            throw new AssertionError(name + " first=" + afterFirst + " sdp=" + device.sdp +
                " profiles=" + device.profiles + " logs=" + logs);
        }
        if (name.equals("sdk36_field") && logs.stream().noneMatch(s -> s.contains("visit=1") && s.contains("sdpSubmitted=true"))) {
            throw new AssertionError("Missing authenticated old visit -> departure -> return: " + logs);
        }
        System.out.println(String.join("\t", "RESULT", name, Integer.toString(sdk), Integer.toString(device.sdp),
            Integer.toString(device.profiles), Integer.toString(afterFirst), Integer.toString(validated),
            Boolean.toString(context.receiver != null), Boolean.toString(wifi.callback != null),
            Long.toString(device.firstSdpMs < 0 ? -1 : device.firstSdpMs - delivered)));
        for (String message : logs) System.out.println("TRACE\t" + name + "\t" + message);
        recovery.stop();
    }

    public static void main(String[] args) {
        for (String name : List.of("sdk36_field", "no_association_sdk36", "platform_declines_and_duplicate",
                "ssid_only_before_wifi")) new Recovery222(args).run(name, 36, 1, 0);
        for (String name : List.of("auto_off_selected_null", "auto_off_during_delay", "listeners_wait",
                "peer_transport", "inbound_seen", "peer_during_delay", "network_only", "ssid_only_with_wifi",
                "not_bonded", "stale_scan", "no_connect_permission", "no_location_at_submit",
                "untrusted_network", "stop_during_delay")) new Recovery222(args).run(name, 36, 0, 0);
        new Recovery222(args).run("sdk35", 35, 0, 0);
        new Recovery222(args).run("sdk37", 37, 0, 1);
        new Recovery222(args).run("no_association_sdk37", 37, 0, 0);
    }
}
