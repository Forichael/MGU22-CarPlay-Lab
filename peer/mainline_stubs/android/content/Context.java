package android.content;

import android.net.ConnectivityManager;
import android.net.nsd.NsdManager;

public class Context {
    public static final String NSD_SERVICE = "servicediscovery";
    private final ConnectivityManager connectivity = new ConnectivityManager();
    private final NsdManager nsd = new NsdManager();

    public Context getApplicationContext() { return this; }

    public Object getSystemService(String name) {
        return NSD_SERVICE.equals(name) ? nsd : null;
    }

    public <T> T getSystemService(Class<T> service) {
        return service == ConnectivityManager.class ? service.cast(connectivity) : null;
    }
}
