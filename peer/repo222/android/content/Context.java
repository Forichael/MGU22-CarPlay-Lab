package android.content;

import android.net.ConnectivityManager;
import android.net.nsd.NsdManager;
import android.net.wifi.WifiManager;
import java.lang.reflect.Proxy;

public class Context {
    public final ConnectivityManager cm = new ConnectivityManager();
    public final WifiManager wifi = new WifiManager();
    private final SharedPreferences prefs = (SharedPreferences) Proxy.newProxyInstance(
        getClass().getClassLoader(), new Class<?>[]{SharedPreferences.class}, (proxy, method, args) -> {
            // Seed only the selected vehicle and the persistent lab host name.
            String key = (String) args[0];
            if (key.equals("hostname")) return "hcb-lab222";
            if (key.equals("target_car_mac")) return "02:00:00:00:00:45";
            if (key.equals("bmw_bssid_02:00:00:00:00:45")) return "02:00:00:00:00:67";
            if (key.equals("paired_cars")) return java.util.Set.of("02:00:00:00:00:45|BMW Lab|1");
            if (key.equals("known_car_networks")) return java.util.Set.of("Lab222|02:00:00:00:00:45");
            if (key.equals("auto_connect_on_bt")) return true;
            if (key.equals("mdns_diagnostic_socket_enabled")) return false;
            if (args.length == 2 && method.getName().startsWith("get")) return args[1];
            throw new UnsupportedOperationException(method.toString());
        });
    public Context getApplicationContext() { return this; }
    public java.io.File getFilesDir() { return new java.io.File(System.getProperty("java.io.tmpdir")); }
    public SharedPreferences getSharedPreferences(String name, int mode) { return prefs; }
    public Object getSystemService(String name) {
        if ("servicediscovery".equals(name)) return new NsdManager();
        if ("wifi".equals(name)) return wifi;
        throw new UnsupportedOperationException(name);
    }
    public <T> T getSystemService(Class<T> type) {
        if (type == ConnectivityManager.class) return type.cast(cm);
        if (type == WifiManager.class) return type.cast(wifi);
        if (type == android.bluetooth.BluetoothManager.class) return type.cast(new android.bluetooth.BluetoothManager());
        throw new UnsupportedOperationException(type.getName());
    }
}
