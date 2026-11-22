package io.github.hypercar.core;

/** Two supplied JNI observations: trusted fixture and no active media session at ACL-down. */
public final class RustCoreBridge {
    public static final RustCoreBridge INSTANCE = new RustCoreBridge();
    public int nativeInspectBmwPairing(String path, String receiver) { return 1; }
    public boolean nativeCanKeepWifiSession() { return false; }
}
