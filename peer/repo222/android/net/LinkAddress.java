package android.net;

import java.net.*;
public class LinkAddress {
    private final InetAddress addr;
    private final int prefix;
    public LinkAddress(String ip, int prefix) {
        try { addr = InetAddress.getByName(ip); } catch (Exception e) { throw new IllegalArgumentException(e); }
        this.prefix = prefix;
    }
    public InetAddress getAddress() { return addr; }
    public int getPrefixLength() { return prefix; }
}
