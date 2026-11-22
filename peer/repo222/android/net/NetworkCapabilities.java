package android.net;

public class NetworkCapabilities {
    public boolean hasTransport(int transport) { return transport == 1; }
    public TransportInfo getTransportInfo() { return new android.net.wifi.WifiInfo(); }
}
