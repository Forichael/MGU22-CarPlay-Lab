package android.net;

import java.util.List;

public class LinkProperties {
    private final List<LinkAddress> addresses = List.of(new LinkAddress("127.0.0.1"), new LinkAddress("::1"));

    public List<LinkAddress> getLinkAddresses() { return addresses; }
}
