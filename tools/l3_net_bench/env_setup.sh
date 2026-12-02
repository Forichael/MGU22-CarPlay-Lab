#!/usr/bin/env bash
# Isolated MGU22 lab. up retains the namespaces until down; the suite uses --defer-phone.
set -euo pipefail
export LC_ALL=C

state=/run/mgu22-l3-bench
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ssid=BMW-MGU22-LAB

fail() { printf 'l3-net-bench: %s\n' "$*" >&2; return 1; }

process_start() {
    local statline
    local -a columns
    statline=$(<"/proc/$1/stat") || return 1
    read -ra columns <<<"${statline##*) }"
    [[ ${columns[0]:-Z} != Z && ${columns[0]:-X} != X ]] || return 1
    printf '%s' "${columns[19]}"
}

daemon_running() {
    local name=$1 ns=$2 pid started now
    [[ -f "$state/$name.pid" ]] || return 1
    read -r pid started <"$state/$name.pid" || return 1
    [[ $pid =~ ^[1-9][0-9]*$ && $started =~ ^[0-9]+$ && -r /proc/$pid/stat ]] || return 1
    now=$(process_start "$pid") || return 1
    [[ $now == "$started" && /proc/$pid/ns/net -ef /run/netns/$ns ]]
}

start_daemon() {
    local name=$1 ns=$2 pid started logs
    shift 2
    logs=$(<"$state/log-dir")
    ip netns exec "$ns" "$@" 9>&- </dev/null >>"$logs/$name.log" 2>&1 &
    pid=$!
    if ! started=$(process_start "$pid" 2>/dev/null); then
        fail "$name exited on launch. See $logs/$name.log"
        return 1
    fi
    printf '%s %s\n' "$pid" "$started" >"$state/$name.pid"
}

stop_daemon() {
    local name=$1 ns=$2 pid started i
    if daemon_running "$name" "$ns"; then
        read -r pid started <"$state/$name.pid"
        kill -TERM "$pid" 2>/dev/null || true
        for ((i=0; i<60; ++i)); do
            daemon_running "$name" "$ns" || break
            sleep 0.05
        done
        if daemon_running "$name" "$ns"; then
            kill -KILL "$pid" 2>/dev/null || true
            for ((i=0; i<20; ++i)); do
                daemon_running "$name" "$ns" || break
                sleep 0.05
            done
        fi
        if daemon_running "$name" "$ns"; then
            fail "$name still running (PID $pid)"
            return 1
        fi
    fi
    rm -f -- "$state/$name.pid"
}

namespace_exists() {
    [[ -e /run/netns/$1 ]]
}

namespace_identity() {
    stat -Lc '%d:%i' "/run/netns/$1"
}

delete_namespace() {
    local ns=$1 current pids
    [[ -f "$state/$ns.id" ]] || return 0
    if namespace_exists "$ns"; then
        current=$(namespace_identity "$ns") || return 1
        if [[ $current != "$(<"$state/$ns.id")" ]]; then
            fail "$ns has been replaced"
            return 1
        fi
        pids=$(ip netns pids "$ns") || return 1
        if [[ -n $pids ]]; then
            fail "$ns still has processes: $pids"
            return 1
        fi
        ip netns delete "$ns" || return 1
    fi
    rm -f -- "$state/$ns.id"
}

cleanup() {
    local failed=0
    [[ -d $state ]] || return 0
    stop_daemon supplicant ns_phone || failed=1
    stop_daemon hostapd ns_hu || failed=1
    stop_daemon dnsmasq ns_hu || failed=1
    delete_namespace ns_phone || failed=1
    delete_namespace ns_hu || failed=1
    (( failed == 0 )) || return 1
    if [[ -f "$state/loaded-hwsim" ]]; then
        modprobe -r mac80211_hwsim || return 1
        rm -f -- "$state/loaded-hwsim" || return 1
    fi
    rm -f -- "$state"/{owner,mode,phone-iface,log-dir,hostapd.conf,wpa.conf,dnsmasq.conf,dnsmasq.leases,dnsmasq.native.pid} \
        "$state"/{hostapd,supplicant,dnsmasq}.log || return 1
    rmdir -- "$state"
}

create_namespaces() {
    local ns
    for ns in ns_hu ns_phone; do
        ip netns add "$ns" || return 1
        namespace_identity "$ns" >"$state/$ns.id" || return 1
        ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=0 \
            net.ipv6.conf.default.disable_ipv6=0 || return 1
        ip -n "$ns" link set lo up || return 1
    done
    ip -n ns_hu link add br67 address 02:00:00:00:67:01 type bridge mcast_snooping 0 || return 1
    ip -n ns_hu addr add 172.16.222.97/20 dev br67 || return 1
    ip -n ns_hu link set br67 up
}

wait_for_log() {
    local name=$1 ns=$2 expected=$3 logs i
    logs=$(<"$state/log-dir")
    for ((i=0; i<100; ++i)); do
        if daemon_running "$name" "$ns" && grep -Fq -- "$expected" "$logs/$name.log"; then
            return 0
        fi
        sleep 0.05
    done
    tail -n 15 -- "$logs/$name.log" >&2 || true
    fail "$name failed to become ready"
}

is_hwsim() {
    local device
    device=$(readlink -f "/sys/class/ieee80211/$1/device") || return 1
    [[ $device == */mac80211_hwsim/hwsim[0-9]* ]]
}

hwsim_interface() {
    iw dev | awk -v phy="phy#${1#phy}" '
        /^phy#/ { current = $1 }
        $1 == "Interface" && current == phy { print $2; exit }
    '
}

setup_hwsim() {
    local hu_phy=phy0 phone_phy=phy1 phy device hu_iface phone_iface flags info
    local -a radios=()
    local tool
    for tool in modprobe iw hostapd wpa_supplicant; do
        command -v "$tool" >/dev/null || { fail "missing $tool"; return 1; }
    done
    if [[ ! -d /sys/module/mac80211_hwsim ]]; then
        modprobe mac80211_hwsim radios=2 || return 1
        : >"$state/loaded-hwsim" || return 1
    fi
    if ! is_hwsim "$hu_phy" || ! is_hwsim "$phone_phy"; then
        # The kernel can assign new phy indices after unloading and reloading the module.
        for device in /sys/class/ieee80211/phy*; do
            phy=${device##*/}
            if is_hwsim "$phy"; then radios+=("$phy"); fi
        done
        if (( ${#radios[@]} != 2 )); then
            fail "could not identify the pair of hwsim radios"
            return 1
        fi
        hu_phy=${radios[0]} phone_phy=${radios[1]}
    fi
    hu_iface=$(hwsim_interface "$hu_phy") || return 1
    phone_iface=$(hwsim_interface "$phone_phy") || return 1
    [[ -n $hu_iface && -n $phone_iface ]] || { fail "missing hwsim interfaces"; return 1; }
    for device in "$hu_iface" "$phone_iface"; do
        info=$(ip -o link show dev "$device") || return 1
        flags=${info#*<}
        if [[ ",${flags%%>*}," == *,UP,* ]]; then
            fail "$device is already up in the initial namespace"
            return 1
        fi
    done
    iw phy "$hu_phy" set netns name ns_hu || return 1
    iw phy "$phone_phy" set netns name ns_phone || return 1
    ip -n ns_hu link show "$hu_iface" >/dev/null || return 1
    ip -n ns_phone link show "$phone_iface" >/dev/null || return 1
    printf '%s\n' "$phone_iface" >"$state/phone-iface" || return 1
    cat >"$state/hostapd.conf" <<EOF || return 1
interface=$hu_iface
driver=nl80211
bridge=br67
ssid=$ssid
hw_mode=g
channel=6
auth_algs=1
EOF
    cat >"$state/wpa.conf" <<EOF || return 1
ap_scan=1
p2p_disabled=1
network={
    ssid="$ssid"
    key_mgmt=NONE
}
EOF
    start_daemon hostapd ns_hu hostapd "$state/hostapd.conf" || return 1
    wait_for_log hostapd ns_hu AP-ENABLED || return 1
    # AP-ENABLED should follow bridge enrolment. Check the actual master as well.
    info=$(ip -n ns_hu -o link show dev "$hu_iface") || return 1
    [[ $info == *" master br67 "* ]] || fail "$hu_iface is not attached to br67"
}

setup_veth() {
    ip -n ns_hu link add veth-hu type veth peer name veth-phone netns ns_phone || return 1
    ip -n ns_hu link set veth-hu master br67 || return 1
    ip -n ns_hu link set veth-hu up || return 1
    printf '%s\n' veth-phone >"$state/phone-iface"
}

link_up() {
    local mode=$1 iface i
    iface=$(<"$state/phone-iface")
    # Broadcast DHCP replies arrive before the station has an IPv4 route.
    ip netns exec ns_phone sysctl -qw net.ipv4.conf.all.rp_filter=0 \
        "net.ipv4.conf.$iface.rp_filter=0" "net.ipv6.conf.$iface.disable_ipv6=0" || return 1
    ip -n ns_phone link set "$iface" up || return 1
    if [[ $mode == hwsim ]]; then
        if ! daemon_running supplicant ns_phone; then
            start_daemon supplicant ns_phone wpa_supplicant -D nl80211 -i "$iface" \
                -c "$state/wpa.conf" || return 1
        fi
        for ((i=0; i<100; ++i)); do
            if daemon_running supplicant ns_phone &&
                ip netns exec ns_phone iw dev "$iface" link | grep -Fq "SSID: $ssid"; then
                return 0
            fi
            sleep 0.1
        done
        tail -n 15 -- "$(<"$state/log-dir")/supplicant.log" >&2 || true
        fail "phone did not associate with $ssid"
    fi
}

link_down() {
    local iface
    iface=$(<"$state/phone-iface")
    stop_daemon supplicant ns_phone || return 1
    ip -n ns_phone link set "$iface" down || return 1
    ip -n ns_phone -4 addr flush dev "$iface"
}

start_dhcp_server() {
    cat >"$state/dnsmasq.conf" <<EOF
interface=br67
except-interface=lo
bind-interfaces
user=root
port=0
no-hosts
no-resolv
no-poll
dhcp-authoritative
dhcp-broadcast
dhcp-range=172.16.222.105,172.16.222.126,255.255.240.0,12h
dhcp-option=3,172.16.222.97
dhcp-option=6
dhcp-leasefile=$state/dnsmasq.leases
pid-file=$state/dnsmasq.native.pid
log-dhcp
log-facility=-
EOF
    start_daemon dnsmasq ns_hu dnsmasq --keep-in-foreground --conf-file="$state/dnsmasq.conf"
    wait_for_log dnsmasq ns_hu "DHCP, IP range"
}

start_state() {
    mkdir -- "$state" || return 1
    printf '%s\n' "${L3_BENCH_OWNER:-standalone}" >"$state/owner" || return 1
    local logs=${1:-${L3_BENCH_LOG_DIR:-$state}}
    mkdir -p -- "$logs" || return 1
    printf '%s\n' "$logs" >"$state/log-dir" || return 1
    # Readiness checks must see this attempt's output.
    : >"$logs/hostapd.log" || return 1
    : >"$logs/supplicant.log" || return 1
    : >"$logs/dnsmasq.log"
}

check_owner() {
    if [[ -n ${L3_BENCH_OWNER:-} && -d $state &&
          $L3_BENCH_OWNER != "$(<"$state/owner")" ]]; then
        fail "the active bench belongs to another run"
    fi
}

up_exit() {
    local status=$?
    trap - EXIT INT TERM
    cleanup || printf 'l3-net-bench: cleanup incomplete\n' >&2
    exit "$status"
}

up() {
    local mode=$1 defer=$2
    if [[ -d $state ]] || namespace_exists ns_hu || namespace_exists ns_phone; then
        fail "ns_hu or ns_phone is already in use. Check status and down."
        return 1
    fi
    trap up_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    start_state
    if command -v modprobe >/dev/null; then modprobe bridge || true; fi
    create_namespaces
    if [[ $mode != veth ]]; then
        if setup_hwsim && { [[ $defer == yes ]] || link_up hwsim; }; then
            mode=hwsim
        elif [[ $mode == auto ]]; then
            printf 'l3-net-bench: hwsim setup failed. Falling back to veth.\n' >&2
            cleanup
            if [[ -n ${L3_BENCH_LOG_DIR:-} ]]; then
                start_state "$L3_BENCH_LOG_DIR/veth-fallback"
            else
                start_state
            fi
            create_namespaces
            mode=veth
        else
            fail "hwsim setup failed"
            return 1
        fi
    fi
    if [[ $mode == veth ]]; then
        setup_veth
        if [[ $defer == no ]]; then link_up veth; fi
    fi
    printf '%s\n' "$mode" >"$state/mode"
    start_dhcp_server
    if [[ $defer == no ]]; then
        ip netns exec ns_phone "${L3_BENCH_PYTHON:-python3}" "$script_dir/dhcp_client.py" \
            "$(<"$state/phone-iface")"
    fi
    trap - EXIT INT TERM
    status
}

status() {
    if [[ -f "$state/mode" ]]; then
        printf 'mode=%s\nphone_interface=%s\n' "$(<"$state/mode")" "$(<"$state/phone-iface")"
    else
        printf 'mode=down\n'
    fi
    ip netns list
}

main() {
    local action=${1:-} mode=auto defer=no
    if (( $# )); then shift; fi
    while (( $# )); do
        case $1 in
            --mode) mode=${2:-}; shift ;;
            --defer-phone) defer=yes ;;
            *) fail "unknown option: $1"; return 2 ;;
        esac
        shift
    done
    case $mode in auto|hwsim|veth) ;; *) fail "invalid mode: $mode"; return 2 ;; esac
    case $action in
        up|down|status|link-up|link-down) ;;
        *) fail "usage: $0 {up|down|status|link-up|link-down} [--mode auto|hwsim|veth] [--defer-phone]"
           return 2 ;;
    esac
    (( EUID == 0 )) || { fail "run as root in WSL2"; return 1; }
    umask 077
    exec 9>/run/mgu22-l3-bench.lock
    flock -x 9
    case $action in
        up) up "$mode" "$defer" ;;
        down) check_owner; cleanup ;;
        status) status ;;
        link-up|link-down)
            check_owner
            [[ -f "$state/mode" ]] || { fail "bench is down"; return 1; }
            if [[ $action == link-up ]]; then link_up "$(<"$state/mode")"; else link_down; fi ;;
    esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    main "$@"
fi
