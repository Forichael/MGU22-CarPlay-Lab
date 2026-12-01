package android.net;

import java.net.InetAddress;
import java.net.UnknownHostException;

public class LinkAddress {
    private final InetAddress address;

    public LinkAddress(String literal) {
        try {
            address = InetAddress.getByName(literal);
        } catch (UnknownHostException failure) {
            throw new IllegalArgumentException(literal, failure);
        }
    }

    public InetAddress getAddress() { return address; }
}
