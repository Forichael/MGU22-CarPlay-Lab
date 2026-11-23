"""私有会话总线上的正常、静默和迟到应答对端；不连接系统总线。"""

import sys
import dbus
import dbus.lowlevel as wire
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib

DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
name, path, interface = (
    "lab.returntest",
    "/lab/returntest",
    "org.bluez.bluez.Service.v3_0",
)
mode = sys.argv[1]
bus.request_name(name)


def handle(conn, msg):
    if msg.get_type() != wire.MESSAGE_TYPE_METHOD_CALL:
        return
    member = msg.get_member()
    print("METHOD", msg.get_interface(), msg.get_path(), member, flush=True)
    reply = wire.MethodReturnMessage(msg)
    if member == "GetManagedObjects":
        reply.append({path: {interface: {}}}, signature="a{oa{sa{sv}}}")
    elif member == "Introspect":
        reply.append(
            f'<node><interface name="{interface}"><method name="Connect"><arg type="y" direction="out"/></method></interface></node>',
            signature="s",
        )
    elif member == "Connect":
        if mode == "silent":
            return
        reply.append(dbus.Byte(13 if mode == "reject" else 0), signature="y")
        if mode == "late":

            def respond():
                conn.send_message(reply)
                print("LATE_SENT", flush=True)
                return False

            GLib.timeout_add(11000, respond)
            return
    elif member == "GetAll":
        reply.append({}, signature="a{sv}")
    else:
        reply = wire.ErrorMessage(
            msg, "org.freedesktop.DBus.Error.UnknownMethod", member
        )
    conn.send_message(reply)


bus.add_message_filter(handle)
print("READY", flush=True)
GLib.MainLoop().run()
