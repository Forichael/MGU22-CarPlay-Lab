package android.net;

import java.util.HashSet;
import java.util.Set;
public class ConnectivityManager {
    public final Set<NetworkCallback> callbacks = new HashSet<>();
    public LinkProperties getLinkProperties(Network n) { return new LinkProperties(); }
    public NetworkCapabilities getNetworkCapabilities(Network n) { return n == null ? null : new NetworkCapabilities(); }
    public Network getActiveNetwork() { return null; }
    public Network getBoundNetworkForProcess() { return null; }
    public void registerNetworkCallback(NetworkRequest r, NetworkCallback cb) { callbacks.add(cb); }
    public void unregisterNetworkCallback(NetworkCallback cb) { callbacks.remove(cb); }
    public boolean bindProcessToNetwork(Network n) { return true; }
    public static class NetworkCallback {
        public void onLost(Network n) { }
        public void onLinkPropertiesChanged(Network n, LinkProperties p) { }
        public void onCapabilitiesChanged(Network n, NetworkCapabilities c) { }
    }
}
