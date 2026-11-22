package android.net.wifi;

import android.net.TransportInfo;
public class WifiInfo implements TransportInfo {
    public String getSSID() { return "Lab222"; }
    public String getBSSID() { return "02:00:00:00:00:67"; }
    public int describeContents() { return 0; }
    public void writeToParcel(android.os.Parcel dest, int flags) { throw new UnsupportedOperationException(); }
}
