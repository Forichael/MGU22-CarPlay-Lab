package android.net;

import java.net.*;
import java.util.List;
public class LinkProperties {
    public String getInterfaceName() {
        try { return NetworkInterface.getByInetAddress(InetAddress.getByName("127.0.0.1")).getName(); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }
    public List<LinkAddress> getLinkAddresses() {
        return List.of(new LinkAddress("127.0.0.1", 8), new LinkAddress("192.0.2.22", 24));
    }
}
