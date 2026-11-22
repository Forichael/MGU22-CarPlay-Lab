package android.net;

public class Network {
    private final String label;
    public Network(String label) { this.label = label; }
    public void bindSocket(java.net.DatagramSocket socket) { }
    public long getNetworkHandle() { return label.hashCode(); }
    @Override public String toString() { return label; }
}
