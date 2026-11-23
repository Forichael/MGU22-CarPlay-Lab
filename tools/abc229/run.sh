#!/usr/bin/env bash
# 在 WSL 的私有总线上运行四种正常客户端应答情形。依赖位置见 229 文档。
set -euo pipefail
cd "$(dirname "$0")/../.."
work="$PWD/out/229"
firmware="${ABC229_FIRMWARE:-../carplay-research/firmware-analysis}"
cross="${ABC229_CROSS_USR:-$HOME/.cache/hcb229/cross/usr}"
hdr="${ABC229_DBUS_DEV_USR:-$HOME/.cache/hcb229/hosthdr/usr}"
mkdir -p "$work/lib"
python3 tools/abc229/extract_runtime.py "$firmware/20261120-176-carplay/base.ext4" "$work/runtime"
core=("$work"/src/capicxx-core*/include)
binding=("$work"/src/capicxx-dbus*/include)
PATH="$cross/bin:$PATH" LD_LIBRARY_PATH="$cross/lib/x86_64-linux-gnu" \
    aarch64-linux-gnu-g++-15 -std=c++17 --sysroot="$(dirname "$cross")" \
    -Wno-deprecated-declarations -O1 -I"${core[0]}" -I"${binding[0]}" \
    -I"$hdr/include/dbus-1.0" -I"$hdr/lib/x86_64-linux-gnu/dbus-1.0/include" \
    tools/abc229/probe.cpp -o "$work/probe" -L"$work/runtime" \
    -Wl,-rpath-link,"$work/runtime" -Wl,-rpath-link,"$cross/aarch64-linux-gnu/lib" \
    -l:libCommonAPI-DBus.so.3.2.3 -l:libCommonAPI.so.3.2.3 -ldl -pthread
for version in 007_022_010 006_012_003; do
    image="$firmware/20261120-psdz-ivi/$version/ivi.ext4"
    proxy="$work/lib/proxy-$version.so"
    test -r "$image"
    temp_proxy=$(mktemp)
    debugfs -R "dump /rootfs/usr/lib/libbluez.proxy.dbus.so.3.2.3-1.0 $temp_proxy" "$image"
    readelf -h "$temp_proxy" >/dev/null
    mv "$temp_proxy" "$proxy"
    for mode in accept reject silent late; do
        logs="$work/$version-$mode"
        mkdir -p "$logs"
        dbus-run-session -- bash -eu -c '
            export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
            ulimit -c 0
            /usr/bin/python3 tools/abc229/peer.py "$1" >"$2/peer.log" 2>&1 &
            peer=$!
            trap "kill $peer 2>/dev/null || true" EXIT
            for n in $(seq 1 60); do grep -q READY "$2/peer.log" && break; sleep 0.05; done
            grep -q READY "$2/peer.log"
            timeout 24s "$3/qemu-tree/usr/bin/qemu-aarch64" -L "$4" \
                -E LD_LIBRARY_PATH="$4/lib:$3/runtime" "$3/probe" "$5" "$1" >"$2/client.log" 2>&1
        ' _ "$mode" "$logs" "$work" "$cross/aarch64-linux-gnu" "$proxy"
        cat "$logs/client.log"
    done
done
