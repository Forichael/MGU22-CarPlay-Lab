import java.io.IOException;
import java.net.*;
import java.nio.channels.DatagramChannel;
import java.util.HashMap;

/** JVM multicast transport only. Replies to our ephemeral query client traverse real loopback UDP. */
public final class LoopbackMdns222 extends DatagramSocketImpl {
    private DatagramSocket local;
    private final HashMap<Integer, Object> options = new HashMap<>();
    public static volatile int listenerPort;
    public static volatile long processedDatagrams;
    public static volatile long multicastSends;
    public static volatile long unicastSends;
    private int queryPort;
    private boolean received;

    @Override protected void create() throws SocketException {
        try {
            // DatagramChannel uses the JDK channel provider independently of the socket factory.
            local = DatagramChannel.open(StandardProtocolFamily.INET).socket();
        } catch (IOException e) { throw new SocketException(e.toString()); }
    }
    @Override protected void bind(int port, InetAddress ignored) throws SocketException {
        local.bind(new InetSocketAddress("127.0.0.1", 0));
        localPort = local.getLocalPort();
        if (port == 5353) listenerPort = localPort;
    }
    @Override protected void send(DatagramPacket p) throws IOException {
        if (p.getAddress().isMulticastAddress()) {
            multicastSends++;
            return;
        }
        if (!p.getAddress().isLoopbackAddress()) throw new IOException("outside loopback");
        // Preserve source port 5353 at the Android-network boundary, where the APP
        // distinguishes standard mDNS from legacy ephemeral-port DNS requests.
        if (p.getPort() != 5353 || queryPort == 0) throw new IOException("unknown mDNS peer");
        unicastSends++;
        local.send(new DatagramPacket(p.getData(), p.getOffset(), p.getLength(), p.getAddress(), queryPort));
    }
    @Override protected void receive(DatagramPacket p) throws IOException {
        if (received) {
            processedDatagrams++;
            received = false;
        }
        local.receive(p);
        queryPort = p.getPort();
        p.setPort(5353);
        received = true;
    }
    @Override public void setOption(int key, Object value) throws SocketException {
        options.put(key, value);
        if (key == SO_TIMEOUT) local.setSoTimeout((int) value);
    }
    @Override public Object getOption(int key) throws SocketException {
        if (key == SO_TIMEOUT) return local.getSoTimeout();
        if (key == SO_BINDADDR) return local.getLocalAddress();
        return options.get(key);
    }
    @Override protected void close() { if (local != null) local.close(); }
    @Override protected void join(InetAddress group) { }
    @Override protected void leave(InetAddress group) { }
    @Override protected void joinGroup(SocketAddress group, NetworkInterface iface) { }
    @Override protected void leaveGroup(SocketAddress group, NetworkInterface iface) { }
    @Override protected void setTimeToLive(int ttl) { }
    @Override protected int getTimeToLive() { return 255; }
    @Override protected void setTTL(byte ttl) { }
    @Override protected byte getTTL() { return (byte) 255; }
    @Override protected int peek(InetAddress peer) { throw new UnsupportedOperationException(); }
    @Override protected int peekData(DatagramPacket packet) { throw new UnsupportedOperationException(); }
}
