package android.net.wifi;

public class WifiManager {
    public MulticastLock createMulticastLock(String name) { return new MulticastLock(); }
    public static class MulticastLock {
        private boolean held;
        public void setReferenceCounted(boolean value) { }
        public void acquire() { held = true; }
        public void release() { held = false; }
        public boolean isHeld() { return held; }
    }
}
