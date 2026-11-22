import android.content.Context;
import android.net.ConnectivityManager.NetworkCallback;
import android.net.LinkProperties;
import android.net.Network;
import io.github.hypercar.net.BmwCtrlPublisher;
import io.github.hypercar.net.CarPlayCtrlAdvertiser;
import io.github.hypercar.session.HyperCarRepo;
import io.github.hypercar.settings.SettingsStore;
import java.io.*;
import java.lang.invoke.*;
import java.lang.reflect.Field;
import java.net.*;
import java.nio.channels.DatagramChannel;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.ConcurrentMap;
import org.xbill.DNS.*;

/** Replay starts after saved-network admission. Production code creates, replaces and closes every TCP listener. */
public class Repo222 {
    static final String MAC = "02:00:00:00:00:22";
    static final String SSID = "Lab222";
    static final String RECEIVER = "02:00:00:00:00:45";
    static void check(boolean value, String description) {
        if (!value) throw new AssertionError(description);
    }
    static void measured(String name, Object value) { System.out.println("MEASURE " + name + " " + value); }
    static Field field(Class<?> type, String name) throws Exception {
        var f = type.getDeclaredField(name);
        f.setAccessible(true);
        return f;
    }
    static Object call(Object owner, String name, Class<?> result, Class<?>[] types, Object... args) throws Throwable {
        var type = owner.getClass();
        return MethodHandles.privateLookupIn(type, MethodHandles.lookup())
            .findVirtual(type, name, MethodType.methodType(result, types)).bindTo(owner).invokeWithArguments(args);
    }
    static void advertisingReady(CarPlayCtrlAdvertiser ctrl) throws InterruptedException {
        long end = System.nanoTime() + 4_000_000_000L;
        while (!ctrl.isAdvertising() && System.nanoTime() < end) Thread.sleep(10);
        check(ctrl.isAdvertising(), "publisher never reported its production ready callback");
    }
    static int ptr(int port, byte[] wire) throws Exception {
        try (DatagramSocket client = DatagramChannel.open(StandardProtocolFamily.INET).socket()) {
            client.bind(new InetSocketAddress("127.0.0.1", 0));
            client.setSoTimeout(150);
            long processed = LoopbackMdns222.processedDatagrams;
            client.send(new DatagramPacket(wire, wire.length, new InetSocketAddress("127.0.0.1", port)));
            DatagramPacket packet = new DatagramPacket(new byte[9000], 9000);
            try { client.receive(packet); }
            catch (SocketTimeoutException silent) {
                check(LoopbackMdns222.processedDatagrams == processed + 1, "missing query in publisher receive loop");
                return 0;
            }
            Message answer = new Message(java.util.Arrays.copyOf(packet.getData(), packet.getLength()));
            check(answer.getHeader().getFlag(Flags.QR), "invalid DNS response");
            check(answer.getSection(Section.ANSWER).stream().anyMatch(r -> r instanceof PTRRecord), "missing PTR");
            return answer.getSection(Section.ADDITIONAL).stream().filter(SRVRecord.class::isInstance)
                .map(SRVRecord.class::cast).findFirst().orElseThrow().getPort();
        }
    }
    static String http(int port, String path) throws Exception {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", port), 1500);
            s.setSoTimeout(2000);
            String request = "GET " + path + " HTTP/1.1\r\nHost: localhost\r\n" +
                "AirPlay-Receiver-Device-ID: 69\r\nConnection: close\r\n\r\n";
            s.getOutputStream().write(request.getBytes(StandardCharsets.US_ASCII));
            s.shutdownOutput();
            try {
                return new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.US_ASCII)).readLine();
            } catch (SocketException reset) {
                return null;
            }
        }
    }
    static void watchSession(HyperCarRepo repo, Context context, Network network) throws Throwable {
        call(repo, "watchSessionNetwork", void.class, new Class<?>[]{Context.class, Network.class}, context, network);
    }
    static void stalePublisher(CarPlayCtrlAdvertiser ctrl, BmwCtrlPublisher old, long token, Network network) throws Throwable {
        var type = CarPlayCtrlAdvertiser.class;
        var lookup = MethodHandles.privateLookupIn(type, MethodHandles.lookup());
        lookup.findStatic(type, "startBmwPublisher$lambda$18", MethodType.methodType(kotlin.Unit.class,
            type, BmwCtrlPublisher.class, long.class, Network.class)).invoke(ctrl, old, token, network);
        lookup.findStatic(type, "startBmwPublisher$lambda$23", MethodType.methodType(kotlin.Unit.class,
            type, Network.class, BmwCtrlPublisher.class, long.class, Exception.class))
            .invoke(ctrl, network, old, token, new IOException("old UDP callback"));
    }
    static Object idleOwner(Network network, CarPlayCtrlAdvertiser ctrl) throws Exception {
        var type = Class.forName("io.github.hypercar.session.HyperCarRepo$BmwIdleControl");
        var constructor = type.getDeclaredConstructor(Network.class, String.class, String.class, CarPlayCtrlAdvertiser.class);
        constructor.setAccessible(true);
        return constructor.newInstance(network, SSID, RECEIVER, ctrl);
    }
    static Set<kotlinx.coroutines.Job> children(HyperCarRepo repo) throws Exception {
        var scope = (kotlinx.coroutines.CoroutineScope) field(repo.getClass(), "scope").get(null);
        var parent = scope.getCoroutineContext().get(kotlinx.coroutines.Job.Key);
        var children = new HashSet<kotlinx.coroutines.Job>();
        parent.getChildren().iterator().forEachRemaining(children::add);
        return children;
    }
    static kotlinx.coroutines.Job onlyNewJob(HyperCarRepo repo, Set<kotlinx.coroutines.Job> previous) throws Exception {
        var latest = children(repo);
        latest.removeAll(previous);
        check(latest.size() == 1, "one pending callback expected, got " + latest.size());
        return latest.iterator().next();
    }
    public static void main(String[] args) throws Throwable {
        DatagramSocket.setDatagramSocketImplFactory(LoopbackMdns222::new);
        var context = new Context();
        SettingsStore.INSTANCE.init(context);
        var repo = HyperCarRepo.INSTANCE;
        var ctrl = (CarPlayCtrlAdvertiser) call(repo, "controlEntry", CarPlayCtrlAdvertiser.class,
            new Class<?>[]{Context.class, String.class, long.class}, context, MAC, 0L);
        check(ctrl.getBmwPersistentHostname(), "BMW profile was not used");
        var oldNetwork = new Network("N1");
        var newNetwork = new Network("N2");
        check(ctrl.ensureForNetwork(SSID, false, oldNetwork, true), "initial publication");
        advertisingReady(ctrl);
        int before = ctrl.getPort();
        measured("initial_port", before);
        var advertiser = ctrl.getClass();
        var oldWatch = (NetworkCallback) field(advertiser, "networkWatch").get(ctrl);
        var oldPublisher = (BmwCtrlPublisher) field(advertiser, "publisher").get(ctrl);
        var reg = field(advertiser, "registration").get(ctrl);
        long oldToken = field(reg.getClass(), "generation").getLong(reg);
        watchSession(repo, context, oldNetwork);
        var sessionField = field(repo.getClass(), "sessionNetworkMonitor");
        var oldSession = (NetworkCallback) sessionField.get(null);
        check(context.cm.callbacks.contains(oldSession) && context.cm.callbacks.contains(oldWatch), "registered callbacks");
        ctrl.updateStandbyNetwork(oldNetwork, false, null);
        check(ctrl.getPort() == before && !ctrl.isAdvertising(), "same Network suspension");
        check(http(before, "/lab/reachability") == null, "suspended listener admitted request");
        check(ctrl.updateStandbyNetwork(oldNetwork, true, new LinkProperties()), "same Network reverify");
        advertisingReady(ctrl);
        check(ctrl.getPort() == before && "HTTP/1.1 200 OK".equals(http(before, "/lab/reachability")), "same Network recovery");
        measured("same_network_recovered_port", ctrl.getPort());
        Object oldIdle = idleOwner(oldNetwork, ctrl);
        // Hold the actual Repo mutex while the old callbacks are delivered. This explicitly
        // exercises the second owner check after the coroutine resumes, as well as the
        // direct callbacks delivered again after the new monitor has been installed.
        var mutex = (kotlinx.coroutines.sync.Mutex) field(repo.getClass(), "autoConnectChanges").get(null);
        Object owner = new Object();
        check(mutex.tryLock(owner), "unable to fence callbacks");
        var bound = field(repo.getClass(), "boundNetwork");
        bound.set(null, oldNetwork);
        var jobsBeforeLoss = children(repo);
        oldSession.onLost(oldNetwork);
        var pendingSessionLoss = onlyNewJob(repo, jobsBeforeLoss);
        var jobsBeforeRetirement = children(repo);
        oldWatch.onLost(oldNetwork);
        var pendingRetirement = onlyNewJob(repo, jobsBeforeRetirement);
        check(ctrl.getPort() == -1, "positive control: current onLost did not retire listener");
        try {
            http(before, "/lab/reachability");
            throw new AssertionError("retired port answered");
        } catch (ConnectException refused) {
            measured("retired_old_port_connect_refused", true);
        }
        var timeline = java.nio.file.Files.readAllLines(java.nio.file.Path.of(args[0]));
        long start = System.nanoTime();
        String[] first = timeline.get(0).split("\t");
        check(first[0].equals("app_listener"), "missing listener boundary");
        awaitTime(start, Double.parseDouble(first[1]));
        Object newIdle = idleOwner(newNetwork, ctrl);
        check(Boolean.TRUE.equals(call(repo, "publishBmwSavedWifi", boolean.class,
            new Class<?>[]{Context.class, newIdle.getClass()}, context, newIdle)), "publish saved BMW Wi-Fi");
        checkpoint(first, ctrl, start, -1);
        advertisingReady(ctrl);
        int current = ctrl.getPort();
        measured("replacement_port", current);
        var publisher = field(advertiser, "publisher").get(ctrl);
        // Same callback identity with wrong Network, retired callbacks with old and replacement Network.
        var currentWatch = (NetworkCallback) field(advertiser, "networkWatch").get(ctrl);
        check(oldWatch != currentWatch && context.cm.callbacks.contains(currentWatch), "replacement callback");
        currentWatch.onLost(oldNetwork);
        oldWatch.onLost(oldNetwork);
        oldWatch.onLost(newNetwork);
        oldWatch.onLinkPropertiesChanged(newNetwork, new LinkProperties());
        stalePublisher(ctrl, oldPublisher, oldToken, oldNetwork);
        watchSession(repo, context, newNetwork);
        check(sessionField.get(null) != oldSession, "new session monitor");
        bound.set(null, newNetwork);
        check(!pendingRetirement.isCompleted() && !pendingSessionLoss.isCompleted(), "callback escaped held mutex");
        mutex.unlock(owner);
        long deadline = System.nanoTime() + 2_000_000_000L;
        while ((!pendingRetirement.isCompleted() || !pendingSessionLoss.isCompleted()) && System.nanoTime() < deadline)
            Thread.sleep(2);
        check(pendingSessionLoss.isCompleted() && !pendingSessionLoss.isCancelled() && pendingRetirement.isCompleted() &&
            !pendingRetirement.isCancelled() && bound.get(null) == newNetwork, "delayed cleanup damaged replacement route");
        measured("old_network_and_session_coroutines_completed", 2);
        bound.set(null, null); // 204 waiting on saved Wi-Fi with no media route bound yet.
        oldSession.onLost(oldNetwork);
        oldSession.onLost(newNetwork);
        // A saved idle record can be superseded while the same advertiser already owns the new Network.
        field(repo.getClass(), "bmwIdleControl").set(null, oldIdle);
        check(Boolean.FALSE.equals(call(repo, "reconcileBmwIdleControl", boolean.class,
            new Class<?>[]{Context.class, boolean.class}, context, false)), "stale idle record reconciliation");
        check(field(repo.getClass(), "bmwIdleControl").get(null) == null, "stale idle not cleared");
        check(field(repo.getClass(), "ctrlAdvertiser").get(null) == ctrl && ctrl.getNetwork() == newNetwork &&
            field(advertiser, "publisher").get(ctrl) == publisher && ctrl.isAdvertising() && ctrl.getPort() == current,
            "late callback retired replacement");
        field(repo.getClass(), "bmwIdleControl").set(null, newIdle);
        @SuppressWarnings("unchecked")
        var infos = (ConcurrentMap<Network, android.net.wifi.WifiInfo>) field(repo.getClass(), "returnWifiInfo").get(null);
        infos.put(newNetwork, new android.net.wifi.WifiInfo());
        var accepted = (AtomicLong) field(advertiser, "connectionSerial").get(ctrl);
        long acceptedBeforeQueries = accepted.get();
        int invitesBeforeQueries = ctrl.getInviteCount();
        int queries = 0;
        int replies = 0;
        for (String line : timeline.subList(1, timeline.size())) {
            String[] row = line.split("\t");
            awaitTime(start, Double.parseDouble(row[1]));
            int reply = -1;
            switch (row[0]) {
                case "app_attempt_wait" -> {
                    if (ctrl.getAttempt() == 0) {
                        // External ACL/FGS initiation and connect job are outside the JVM.
                        field(repo.getClass(), "connectionAttemptId").setLong(null, 2L);
                        ((AtomicBoolean) field(repo.getClass(), "sessionLive").get(null)).set(true);
                        check(ctrl.beginAttempt(2, null), "new connect lease");
                    }
                }
                case "app_reuse" -> {
                    check(ctrl == call(repo, "controlEntry", CarPlayCtrlAdvertiser.class,
                        new Class<?>[]{Context.class, String.class, long.class}, context, MAC, 2L), "attempt 2 failed to reuse listener");
                    ctrl.endAttempt(1);
                    check(ctrl.getAttempt() == 2, "old endAttempt retired new session");
                }
                case "app_acl_down" -> {
                    var lookup = MethodHandles.privateLookupIn(repo.getClass(), MethodHandles.lookup());
                    lookup.findStatic(repo.getClass(), "init$lambda$20$lambda$18", MethodType.methodType(
                        kotlin.Unit.class, Context.class, android.bluetooth.BluetoothDevice.class, boolean.class))
                        .invoke(context, new android.bluetooth.BluetoothDevice(), false);
                    check(repo.getHasCurrentSession(), "ordinary ACL down ended saved-Wi-Fi attempt");
                }
                case "ctrl_ptr" -> {
                    queries++;
                    long multicast = LoopbackMdns222.multicastSends;
                    long unicast = LoopbackMdns222.unicastSends;
                    reply = ptr(LoopbackMdns222.listenerPort, java.util.HexFormat.of().parseHex(row[3]));
                    check(reply == (queries == 2 ? current : 0), "captured PTR reply/SRV mismatch at " + row[2]);
                    check(LoopbackMdns222.multicastSends == multicast && LoopbackMdns222.unicastSends - unicast ==
                        (reply > 0 ? 1 : 0), "unexpected UDP egress at " + row[2]);
                    if (reply > 0) replies++;
                }
                default -> throw new AssertionError("unhandled event " + row[0]);
            }
            check(ctrl.getAttempt() == 2 && ctrl.getPort() == current && ctrl.isAdvertising(), "lost attempt or listener at " + row[2]);
            checkpoint(row, ctrl, start, reply);
        }
        measured("captured_ptrs_processed", queries);
        measured("ptr_responses_with_current_srv", replies);
        measured("accepted_during_five_ptr", accepted.get() - acceptedBeforeQueries);
        measured("invitations_during_five_ptr", ctrl.getInviteCount() - invitesBeforeQueries);
        check(accepted.get() == acceptedBeforeQueries && ctrl.getInviteCount() == invitesBeforeQueries, "unexpected TCP/GET");
        check("HTTP/1.1 200 OK".equals(http(current, "/ctrl-int/1/connect")), "positive GET control");
        check(ctrl.getInviteCount() == invitesBeforeQueries + 1, "positive GET receipt");
        measured("positive_control_http", 200);
        measured("positive_control_new_receipts", ctrl.getInviteCount() - invitesBeforeQueries);
        measured("attempt_after_old_end", ctrl.getAttempt());
        ctrl.stop(false);
        measured("passed", true);
    }
    static void awaitTime(long start, double offsetMs) throws InterruptedException {
        long remaining = start + Math.round(offsetMs * 1_000_000) - System.nanoTime();
        if (remaining > 0) java.util.concurrent.TimeUnit.NANOSECONDS.sleep(remaining);
    }
    static void checkpoint(String[] row, CarPlayCtrlAdvertiser ctrl, long start, int reply) {
        System.out.printf(java.util.Locale.ROOT,
            "CHECKPOINT {\"kind\":\"%s\",\"archive_ms\":%s,\"frame_or_line\":%s,\"completed_ms\":%.3f," +
                "\"port\":%d,\"attempt\":%d,\"advertising\":%s,\"receipt_count\":%d,\"reply_srv\":%s}%n",
            row[0], row[1], row[2], (System.nanoTime() - start) / 1e6, ctrl.getPort(), ctrl.getAttempt(),
            ctrl.isAdvertising(), ctrl.getInviteCount(), reply < 0 ? "null" : String.valueOf(reply));
    }
}
