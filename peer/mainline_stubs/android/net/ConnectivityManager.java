package android.net;

public class ConnectivityManager {
    private final LinkProperties loopback = new LinkProperties();

    public LinkProperties getLinkProperties(Network network) {
        // The interface is stable across the synthetic network generations used to test ticket freshness.
        return network == null ? null : loopback;
    }
}
