import android.content.Context;
import android.net.Network;
import com.forichael.anycar.net.CarPlayCtrlAdvertiser;
import com.forichael.anycar.net.CtrlInvitationMailbox;
import com.forichael.anycar.session.AirplayEndpointHints;
import kotlin.Unit;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.util.HexFormat;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** The loopback listener delivers accepted sockets to the mainline APP's control handler. */
public final class MainlinePhonePeer {
    static final String PHONE_MAC = "02:00:00:00:00:2A";
    private static final long ATTEMPT_ID = 1L;
    private static final long CONNECTION_ID = 1L;

    private static void report(String line) {
        System.out.println("LAB " + line);
        System.out.flush();
    }

    @SuppressWarnings("unchecked")
    private static void visit(BufferedReader commands, boolean stale) throws Exception {
        var callbacks = new AtomicInteger();
        var ctrl = new CarPlayCtrlAdvertiser(new Context(), () -> PHONE_MAC,
            line -> Unit.INSTANCE, (event, attempt) -> Unit.INSTANCE,
            receipt -> { callbacks.incrementAndGet(); return Unit.INSTANCE; }, network -> Unit.INSTANCE);
        var field = CarPlayCtrlAdvertiser.class.getDeclaredField("mailbox");
        field.setAccessible(true);
        var mailbox = (CtrlInvitationMailbox<Network>) field.get(ctrl);
        mailbox.bindNetwork(new Network(1));
        var ticket = mailbox.ticket(null);
        if (stale) mailbox.bindNetwork(new Network(2));

        var handler = CarPlayCtrlAdvertiser.class.getDeclaredMethod("handleClient", Socket.class,
            long.class, CtrlInvitationMailbox.Ticket.class);
        handler.setAccessible(true);
        try (var listener = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            var served = new FutureTask<Integer>(() -> {
                try (var socket = listener.accept()) {
                    handler.invoke(ctrl, socket, CONNECTION_ID, ticket);
                    return 1;
                } catch (SocketException failure) {
                    if (listener.isClosed()) return 0;
                    throw failure;
                }
            });
            var thread = new Thread(served, "lab-mainline-get");
            thread.setDaemon(true);
            thread.start();
            report("READY " + listener.getLocalPort());

            String command = commands.readLine();
            listener.close();
            if (command == null) return;
            if (!command.equals("FINISH")) throw new IllegalArgumentException(command);
            int accepted = served.get(12, TimeUnit.SECONDS);

            var invitation = mailbox.getLatest();
            long claimedConnection = -1;
            if (invitation != null) {
                if (!ctrl.beginAttempt(ATTEMPT_ID, invitation)) throw new IllegalStateException("claim rejected");
                var owned = mailbox.getLatest();
                var target = new AirplayEndpointHints().invited(owned.getHost());
                Long connectionId = owned.getConnectionId();
                if (!target.getHost().equals("127.0.0.1") || target.getPort() != 7000
                        || owned.getTicket().getAttempt() != ATTEMPT_ID || owned.getReceipt() != invitation.getReceipt()
                        || (connectionId != null && connectionId != CONNECTION_ID)
                        || !mailbox.discard(owned) || mailbox.discard(owned)) {
                    throw new IllegalStateException("unexpected invitation owner, target or reuse");
                }
                claimedConnection = connectionId != null ? connectionId : CONNECTION_ID;
            }
            report("RESULT " + accepted + " " + callbacks.get() + " " + (invitation == null ? 0 : 1)
                + " " + claimedConnection);
        }
    }

    public static void main(String[] args) throws Exception {
        var commands = new BufferedReader(new InputStreamReader(System.in));
        if (args.length == 1 && args[0].equals("samples")) {
            MainlineBluetoothSession.checkSample(HexFormat.of().parseHex(commands.readLine()));
            report("SAMPLES");
            return;
        }
        String command;
        while ((command = commands.readLine()) != null) {
            switch (command) {
                case "EXIT" -> { return; }
                case "BT_GOOD", "BT_BAD" -> {
                    byte[] identification = HexFormat.of().parseHex(commands.readLine());
                    int[] observed = MainlineBluetoothSession.exchange(command.equals("BT_GOOD"), identification);
                    report("IAP " + observed[0] + " " + observed[1] + " " + observed[2] + " " + observed[3]);
                }
                case "FRESH", "STALE" -> visit(commands, command.equals("STALE"));
                default -> throw new IllegalArgumentException(command);
            }
        }
    }
}
