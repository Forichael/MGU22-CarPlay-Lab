import android.net.Network;
import android.content.Context;
import io.github.hypercar.net.CarPlayCtrlAdvertiser;
import io.github.hypercar.net.CtrlInvitationMailbox;
import kotlin.Unit;
import kotlin.jvm.functions.Function0;
import kotlin.jvm.functions.Function1;
import kotlin.jvm.functions.Function2;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.SocketException;
import java.util.Arrays;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Android network bindings are lab stubs. Each accepted socket goes to the APP's compiled handler. */
public final class PhonePeer {
    private static void report(String line) {
        System.out.println("LAB " + line);
        System.out.flush();
    }

    private static CarPlayCtrlAdvertiser advertiser(AtomicInteger callbacks) throws ReflectiveOperationException {
        Function1<Network, Unit> ignoreNetwork = network -> Unit.INSTANCE;
        Class<?>[] legacy = {Context.class, Function0.class, Function1.class, Function2.class,
            Function1.class, Function1.class, boolean.class, Function1.class};
        Object[] args = {new Context(), (Function0<String>) () -> "02:00:00:00:00:2A",
            (Function1<String, Unit>) line -> Unit.INSTANCE,
            (Function2<CarPlayCtrlAdvertiser.Event, Long, Unit>) (event, attempt) -> Unit.INSTANCE,
            (Function1<CtrlInvitationMailbox.Invitation<Network>, Unit>) receipt -> {
                callbacks.incrementAndGet();
                return Unit.INSTANCE;
            }, ignoreNetwork, true, ignoreNetwork};
        try {
            return CarPlayCtrlAdvertiser.class.getConstructor(legacy).newInstance(args);
        } catch (NoSuchMethodException missingLegacy) {
            // Newer 145A builds add receiver record callbacks. Use the app's default behavior.
            Class<?>[] params = Arrays.copyOf(legacy, 10);
            params[8] = Function1.class;
            params[9] = Function1.class;
            Object[] extended = Arrays.copyOf(args, 10);
            extended[8] = ignoreNetwork;
            extended[9] = (Function1<Network, Long>) network -> null;
            return CarPlayCtrlAdvertiser.class.getConstructor(params).newInstance(extended);
        }
    }

    @SuppressWarnings("unchecked")
    private static void visit(BufferedReader commands, boolean stale) throws Exception {
        var callbacks = new AtomicInteger();
        var ctrl = advertiser(callbacks);
        var field = ctrl.getClass().getDeclaredField("mailbox");
        field.setAccessible(true);
        var mailbox = (CtrlInvitationMailbox<Network>) field.get(ctrl);
        mailbox.bindNetwork(new Network());
        var ticket = mailbox.ticket(null);
        var handler = ctrl.getClass().getDeclaredMethod("handleClient", java.net.Socket.class,
            long.class, CtrlInvitationMailbox.Ticket.class);
        handler.setAccessible(true);
        if (stale) {
            mailbox.bindNetwork(null);
            mailbox.bindNetwork(new Network());
        }
        try (var listener = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            var served = new FutureTask<Integer>(() -> {
                try (var socket = listener.accept()) {
                    handler.invoke(ctrl, socket, 1L, ticket);
                    return 1;
                } catch (SocketException ex) {
                    if (listener.isClosed()) return 0;
                    throw ex;
                }
            });
            var thread = new Thread(served, "lab-app-get");
            thread.setDaemon(true);
            thread.start();
            report("READY " + listener.getLocalPort());
            String command = commands.readLine();
            listener.close(); // Releases the accept on a zero-invitation trajectory.
            if (command == null) return;
            if (!command.equals("FINISH")) throw new IllegalArgumentException(command);
            int accepted = served.get(12, TimeUnit.SECONDS);
            var invitation = mailbox.getLatest();
            long claimedId = -1;
            if (invitation != null) {
                if (!mailbox.beginAttempt(1L, invitation)) throw new IllegalStateException("claim rejected");
                var owned = mailbox.getLatest();
                var target = new io.github.hypercar.session.AirplayEndpointHints().invited(owned.getHost());
                if (!target.getHost().equals("127.0.0.1") || target.getPort() != 7000
                        || owned.getReceiverId() == null || owned.getReceipt() != invitation.getReceipt()
                        || !mailbox.discard(owned) || mailbox.discard(owned))
                    throw new IllegalStateException("unexpected invitation owner, target or reuse");
                claimedId = owned.getReceiverId();
            }
            report("RESULT " + accepted + " " + callbacks.get() + " " + (invitation == null ? 0 : 1) + " " + claimedId);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("samples")) {
            new io.github.hypercar.iap2.Iap2BringupOrderTest()
                .recordedIdentificationSelectsOrdinaryOrWirelessWithoutCrossingLinks();
            new io.github.hypercar.iap2.MfiAccessoryTrustTest()
                .recordedAccessoryChallengesVerifyWithTheShippingTrustAnchor();
            report("SAMPLES");
            return;
        }
        var commands = new BufferedReader(new InputStreamReader(System.in));
        String command;
        while ((command = commands.readLine()) != null) {
            if (command.equals("EXIT")) return;
            if (command.equals("BT_GOOD") || command.equals("BT_BAD")) {
                int[] observed = BluetoothSession.exchange(command.equals("BT_GOOD"),
                    java.nio.file.Path.of(System.getenv("BMW_REPLAY_IDENT")));
                report("IAP " + observed[0] + " " + observed[1] + " " + observed[2] + " " + observed[3]);
                continue;
            }
            if (!command.equals("FRESH") && !command.equals("STALE"))
                throw new IllegalArgumentException(command);
            visit(commands, command.equals("STALE"));
        }
    }
}
