#!/system/bin/sh
MODDIR=${0%/*}

CONF="$MODDIR/config.conf"
LOOP_INTERVAL=10

# conf_enabled KEY DEFAULT: succeeds if KEY is 1/true in config.conf.
conf_enabled() {
    val="$2"
    if [ -f "$CONF" ]; then
        while IFS='=' read -r key value; do
            [ "$key" = "$1" ] && val="$value"
        done < "$CONF"
    fi
    case "$val" in 1|true|TRUE|True) return 0 ;; *) return 1 ;; esac
}

# conf_value KEY DEFAULT: sets CONF_VALUE to KEY's value (or DEFAULT).
conf_value() {
    CONF_VALUE="$2"
    [ -f "$CONF" ] || return 0
    while IFS='=' read -r key value; do
        [ "$key" = "$1" ] && CONF_VALUE="$value"
    done < "$CONF"
}

# read_net_settings: sets TTL and QUEUE/QUEUE_END from config.conf, using the
# same validation as the daemon (internal/config) so rules and daemon agree.
read_net_settings() {
    conf_value TARGET_TTL 64
    case "$CONF_VALUE" in ''|*[!0-9]*) TTL=64 ;; *) TTL=$CONF_VALUE ;; esac
    { [ "$TTL" -ge 1 ] && [ "$TTL" -le 255 ]; } || TTL=64

    conf_value QUEUE_NUM 6464
    case "$CONF_VALUE" in ''|*[!0-9]*) QUEUE=6464 ;; *) QUEUE=$CONF_VALUE ;; esac
    # 4 queues (NumQueues in internal/config) must fit below 65536.
    { [ "$QUEUE" -ge 1 ] && [ "$QUEUE" -le 65531 ]; } || QUEUE=6464
    QUEUE_END=$((QUEUE + 3))
}

# Cellular interface names differ per SoC (Qualcomm rmnet*, MediaTek ccmni*,
# Unisoc seth_lte*/sipa_eth*, 464XLAT v4-*/clat*, ...), so nothing is tied to
# a list of WAN names. TTL rules treat every egress interface as upstream
# EXCEPT these known downstream/local ones (an unexpected modem name is still
# covered; an unexpected downstream name only costs performance), and the DNS
# proxy only accepts traffic FROM them (an unexpected modem name can never
# reach it).
DOWNSTREAM_IFACES="lo wlan+ swlan+ ap+ softap+ p2p+ wigig+ rndis+ ncm+ usb+ bt-pan+ eth+"

apply_default_ttl() {
    echo "$TTL" > /proc/sys/net/ipv4/ip_default_ttl
    echo "$TTL" > /proc/sys/net/ipv6/conf/all/hop_limit
}

read_net_settings

# 1. Android System & DUN Parameters Reset
resetprop tether_dun_required 0
resetprop net.tethering.noprovisioning true
resetprop tether_entitlement_check_state 0
settings put global tether_dun_required 0 2>/dev/null
settings put global tether_entitlement_check_state 0 2>/dev/null

# 2. Kernel Default TTL & Hop Limit
apply_default_ttl

# 3. Network Sysctls
# fq_codel is not made the default qdisc: that would put it on the cellular
# interfaces too (see section 8). Conntrack timeouts keep the kernel
# defaults: shorter ones drop the NAT entry of an idle tethered connection,
# so a server speaking first after the idle time (push, chat, SSH) is reset.
# TCP low-latency sysctls are applied by the loop in section 8 (TCP_LOW_LATENCY)
sysctl -w net.ipv4.tcp_ecn=0 2>/dev/null
sysctl -w net.core.netdev_max_backlog=8192 2>/dev/null
sysctl -w net.ipv4.tcp_fastopen=3 2>/dev/null
sysctl -w net.netfilter.nf_conntrack_max=262144 2>/dev/null

until [ "$(getprop sys.boot_completed)" = 1 ]; do
    sleep 1
done

# Repeat properties after boot completion
resetprop tether_dun_required 0
resetprop net.tethering.noprovisioning true
resetprop tether_entitlement_check_state 0
settings put global tether_dun_required 0 2>/dev/null
settings put global tether_entitlement_check_state 0 2>/dev/null

# 4. Start Go TTL, DPI & DoH Daemon
# Upgrade cleanup: v3.5 and earlier ran the daemon as "nfqttl" with chains
# nfqttli/nfqttlo. Only needed when updating without a reboot; safe to
# remove once nobody upgrades from <= v3.5 in place.
killall -9 nfqttl 2>/dev/null
for hook in PREROUTING OUTPUT; do
    iptables -t mangle -D $hook -j nfqttli 2>/dev/null
    iptables -t mangle -D $hook -j nfqttlo 2>/dev/null
done
for wan in rmnet+ rmnet_data+; do
    iptables -t mangle -D POSTROUTING -o $wan -j nfqttlo 2>/dev/null
done
for chain in nfqttli nfqttlo; do
    iptables -t mangle -F $chain 2>/dev/null
    iptables -t mangle -X $chain 2>/dev/null
done

# DNS-over-HTTPS redirection (port 53 -> 53545) and proxy protection, for
# IPv4 and IPv6. Allowlist: only DNS from downstream (tethered) interfaces is
# redirected, and the proxy port only accepts loopback and downstream
# traffic, so no modem interface (of any name) can reach the resolver and
# the phone is never an open resolver / DNS amplifier on a carrier IP.
# Runs before the daemon starts, so the dual-stack listener is never exposed.
DNS_NAT_CHAIN=tshield_dns
DNS_IN_CHAIN=tshield_dns_in
setup_dns_rules() {
    for proto in udp tcp; do
        # Upgrade cleanup: v3.1-v3.3 redirected to 5353; v3.4-v3.5 redirected
        # without an interface restriction; v3.6 excluded rmnet+ only.
        iptables -t nat -D PREROUTING -p $proto --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null
        iptables -t nat -D PREROUTING -p $proto --dport 53 -j REDIRECT --to-ports 53545 2>/dev/null
        iptables -t nat -D PREROUTING ! -i rmnet+ -p $proto --dport 53 -j REDIRECT --to-ports 53545 2>/dev/null
        iptables -D INPUT -i rmnet+ -p $proto --dport 53545 -j DROP 2>/dev/null
    done

    for ipt in iptables ip6tables; do
        # Protection first and unconditionally: the listener is dual-stack.
        $ipt -N $DNS_IN_CHAIN 2>/dev/null
        $ipt -F $DNS_IN_CHAIN
        for iface in $DOWNSTREAM_IFACES; do
            $ipt -A $DNS_IN_CHAIN -i "$iface" -j RETURN
        done
        $ipt -A $DNS_IN_CHAIN -j DROP
        for proto in udp tcp; do
            $ipt -C INPUT -p $proto --dport 53545 -j $DNS_IN_CHAIN 2>/dev/null ||
                $ipt -I INPUT -p $proto --dport 53545 -j $DNS_IN_CHAIN
        done

        # Redirect. IPv6 NAT may be missing on some kernels; then IPv6 DNS
        # simply isn't redirected (still protected by the rules above).
        $ipt -t nat -N $DNS_NAT_CHAIN 2>/dev/null || $ipt -t nat -L $DNS_NAT_CHAIN -n >/dev/null 2>&1 || continue
        $ipt -t nat -F $DNS_NAT_CHAIN
        for iface in $DOWNSTREAM_IFACES; do
            [ "$iface" = lo ] && continue
            for proto in udp tcp; do
                $ipt -t nat -A $DNS_NAT_CHAIN -i "$iface" -p $proto --dport 53 -j REDIRECT --to-ports 53545
            done
        done
        $ipt -t nat -C PREROUTING -j $DNS_NAT_CHAIN 2>/dev/null ||
            $ipt -t nat -A PREROUTING -j $DNS_NAT_CHAIN
    done
}

# apply_local_dns: with DOH_LOCAL (and DoH) on, the phone's own plain DNS
# (port 53) is redirected to the proxy too. Skipped: lookups to the phone
# itself (local resolvers, tethering DNS), VPNs' own DNS, and the daemon's
# plain fallback queries, which carry the inject mark (a uid can't tell them
# apart: netd sends every app's lookups as root, like the daemon). Only while
# the daemon runs, so a stopped daemon doesn't take the phone's DNS with it.
# Android's Private DNS uses port 853 and is never redirected.
DNS_OUT_CHAIN=tshield_dns_out
LOCAL_DNS_APPLIED=""
apply_local_dns() {
    local_dns=0
    if conf_enabled DOH_LOCAL 0 && conf_enabled DOH_ENABLED 1 && pidof tether_shield >/dev/null; then
        local_dns=1
    fi
    [ "$local_dns" = "$LOCAL_DNS_APPLIED" ] && return 0
    for ipt in iptables ip6tables; do
        $ipt -t nat -N $DNS_OUT_CHAIN 2>/dev/null || $ipt -t nat -L $DNS_OUT_CHAIN -n >/dev/null 2>&1 || continue
        $ipt -t nat -F $DNS_OUT_CHAIN
        $ipt -t nat -C OUTPUT -j $DNS_OUT_CHAIN 2>/dev/null || $ipt -t nat -I OUTPUT -j $DNS_OUT_CHAIN
        [ "$local_dns" = 1 ] || continue
        $ipt -t nat -A $DNS_OUT_CHAIN -o lo -j RETURN
        $ipt -t nat -A $DNS_OUT_CHAIN -o tun+ -j RETURN
        $ipt -t nat -A $DNS_OUT_CHAIN -m mark --mark 0x40000000/0xffe00000 -j RETURN
        for proto in udp tcp; do
            $ipt -t nat -A $DNS_OUT_CHAIN -p $proto --dport 53 -j REDIRECT --to-ports 53545
        done
    done
    LOCAL_DNS_APPLIED="$local_dns"
}

# Daemon messages go to $MODDIR/daemon.log (size-capped by the daemon).
# Raw stderr (e.g. a Go crash trace) goes to daemon.stderr, truncated on each
# start so a crash loop cannot fill the disk; it keeps the last run's trace.
start_daemon() {
    nohup "$MODDIR/tether_shield" </dev/null >"$MODDIR/daemon.stderr" 2>&1 &
}

killall -9 tether_shield 2>/dev/null
# New web UI token every boot (the daemon reuses it across watchdog restarts).
rm -f "$MODDIR/.webui_token"
# The daemon writes which TTL engine is running (nfqueue / ebpf) to
# $MODDIR/ttl_engine. Until it reports eBPF, the full NFQUEUE rules apply.
TTL_ENGINE_FILE="$MODDIR/ttl_engine"
rm -f "$TTL_ENGINE_FILE"
TTL_ENGINE_ACTIVE=nfqueue
read_ttl_engine() {
    engine=nfqueue
    [ -f "$TTL_ENGINE_FILE" ] && read -r engine < "$TTL_ENGINE_FILE"
    [ "$engine" = ebpf ] || engine=nfqueue
}
setup_dns_rules
start_daemon

# 5. High-Efficiency NFQUEUE Mangle Rules
# Cellular interface names differ per SoC, so rules are not tied to a list of
# WAN names; see DOWNSTREAM_IFACES at the top.
WAN_CHAIN=tshield_wan   # POSTROUTING -> skip downstream -> tshield_out
CHAIN=tshield_out       # the actual queueing rules

# tshield_out:
# 1) Intercept ports 80, 443 for GoodbyeDPI / TLS SNI splitting
# 2) Intercept packets whose TTL is not TARGET_TTL, for normalization
# 3) Completely bypass BitTorrent, gaming UDP, and bulk file downloads
# The daemon's own packets (socket mark, InjectMark in internal/netif) are
# never queued: they are already as they should be.
# Packets are spread over 4 queues (QUEUE_NUM..+3, one daemon worker per
# queue, NumQueues in internal/config) by flow hash, preserving per-flow order.
# Falls back to a single queue if --queue-balance is unsupported.
setup_queue_rules() {
    QUEUE_TARGET="--queue-balance $QUEUE:$QUEUE_END --queue-bypass"
    iptables -t mangle -N $CHAIN 2>/dev/null
    iptables -t mangle -F $CHAIN
    if ! iptables -t mangle -A $CHAIN -m ttl ! --ttl-eq "$TTL" -j NFQUEUE $QUEUE_TARGET 2>/dev/null; then
        QUEUE_TARGET="--queue-num $QUEUE --queue-bypass"
        iptables -t mangle -A $CHAIN -m ttl ! --ttl-eq "$TTL" -j NFQUEUE $QUEUE_TARGET
    fi
    # The TLS ClientHello / HTTP request is within the first few packets of a
    # connection, so only those need DPI splitting. Matching just packets 1-12
    # keeps bulk HTTPS (streaming, downloads) out of userspace. Packets with
    # another TTL are still queued by the rule above for TTL normalization.
    # Falls back to queueing all web packets if xt_connbytes is unavailable.
    sysctl -w net.netfilter.nf_conntrack_acct=1 2>/dev/null
    iptables -t mangle -I $CHAIN 1 -p tcp -m multiport --dports 80,443 \
        -m connbytes --connbytes-dir original --connbytes-mode packets --connbytes 1:12 \
        -j NFQUEUE $QUEUE_TARGET 2>/dev/null ||
        iptables -t mangle -I $CHAIN 1 -p tcp -m multiport --dports 80,443 -j NFQUEUE $QUEUE_TARGET

    # IPv6: forwarded packets leave with Hop Limit 63 (or 127/254), which is
    # how carriers detect tethering on IPv6-only / 464XLAT networks. Queue
    # other hop limits to the same queues; the daemon rewrites IPv6 too.
    # Falls back to queueing all upstream IPv6 if the hl match is unavailable.
    ip6tables -t mangle -N $CHAIN 2>/dev/null
    ip6tables -t mangle -F $CHAIN
    ip6tables -t mangle -A $CHAIN -m hl ! --hl-eq "$TTL" -j NFQUEUE $QUEUE_TARGET 2>/dev/null ||
        ip6tables -t mangle -A $CHAIN -j NFQUEUE $QUEUE_TARGET
    # IPv6 web handshakes for DPI splitting, as for IPv4 above.
    ip6tables -t mangle -I $CHAIN 1 -p tcp -m multiport --dports 80,443 \
        -m connbytes --connbytes-dir original --connbytes-mode packets --connbytes 1:12 \
        -j NFQUEUE $QUEUE_TARGET 2>/dev/null ||
        ip6tables -t mangle -I $CHAIN 1 -p tcp -m multiport --dports 80,443 -j NFQUEUE $QUEUE_TARGET

    # With the eBPF engine active, the kernel rewrites TTL / hop limit itself:
    # drop the TTL queue rules and keep only the handshake (DPI) rules.
    if [ "$TTL_ENGINE_ACTIVE" = ebpf ]; then
        iptables -t mangle -D $CHAIN -m ttl ! --ttl-eq "$TTL" -j NFQUEUE $QUEUE_TARGET 2>/dev/null
        ip6tables -t mangle -D $CHAIN -m hl ! --hl-eq "$TTL" -j NFQUEUE $QUEUE_TARGET 2>/dev/null ||
            ip6tables -t mangle -D $CHAIN -j NFQUEUE $QUEUE_TARGET 2>/dev/null
    fi

    # The flushes above removed the per-app skip rules: add them back first.
    SKIP_UIDS_APPLIED=""
    apply_split_exclusions

    for ipt in iptables ip6tables; do
        $ipt -t mangle -N $WAN_CHAIN 2>/dev/null
        $ipt -t mangle -F $WAN_CHAIN
        for iface in $DOWNSTREAM_IFACES; do
            $ipt -t mangle -A $WAN_CHAIN -o "$iface" -j RETURN
        done
        # Link-scoped control traffic keeps its TTL / hop limit (as in the
        # eBPF engine): 1 is meant to stop at the next hop (MLD, traceroute)
        # and routers ignore Neighbor Discovery sent with anything but 255.
        if [ "$ipt" = iptables ]; then
            $ipt -t mangle -A $WAN_CHAIN -m ttl --ttl-eq 1 -j RETURN 2>/dev/null
        else
            $ipt -t mangle -A $WAN_CHAIN -m hl --hl-eq 1 -j RETURN 2>/dev/null
            $ipt -t mangle -A $WAN_CHAIN -p ipv6-icmp -m hl --hl-eq 255 -j RETURN 2>/dev/null
        fi
        $ipt -t mangle -A $WAN_CHAIN -m mark --mark 0x40000000/0xffe00000 -j RETURN
        $ipt -t mangle -A $WAN_CHAIN -j $CHAIN
        $ipt -t mangle -C POSTROUTING -j $WAN_CHAIN 2>/dev/null ||
            $ipt -t mangle -A POSTROUTING -j $WAN_CHAIN
    done
}

# Apps whose web handshakes are never split (SPLIT_EXCLUDE_APPS): some
# servers, such as İşCep's (İşbank), refuse a TLS handshake that arrives in
# pieces. Their port 80/443 packets RETURN from tshield_out before the DPI
# rule. Only the phone's own apps can be matched (by UID), not hotspot clients.
# UIDs come from packages.list (app ID) and the users in /data/user (a
# secondary user's UID is user * 100000 + app ID).
PACKAGES_LIST=/data/system/packages.list
USER_DATA_DIR=/data/user
SKIP_MATCH="-p tcp -m multiport --dports 80,443 -m owner --uid-owner"
SKIP_UIDS_APPLIED=""

# resolve_split_exclusions: sets SKIP_UIDS to the UIDs of the excluded apps.
resolve_split_exclusions() {
    SKIP_UIDS=""
    conf_value SPLIT_EXCLUDE_APPS com.pozitron.iscep
    apps=",$(printf %s "$CONF_VALUE" | tr -d " \t"),"
    [ "$apps" = ",," ] && return 0
    [ -r "$PACKAGES_LIST" ] || return 0
    while read -r name appid rest; do
        case "$apps" in *",$name,"*) ;; *) continue ;; esac
        case "$appid" in ''|*[!0-9]*) continue ;; esac
        for dir in "$USER_DATA_DIR"/*; do
            user="${dir##*/}"
            case "$user" in ''|*[!0-9]*) continue ;; esac
            uid=$((user * 100000 + appid))
            case " $SKIP_UIDS " in *" $uid "*) ;; *) SKIP_UIDS="$SKIP_UIDS $uid" ;; esac
        done
    done < "$PACKAGES_LIST"
}

# apply_split_exclusions: brings the skip rules in tshield_out in line with
# SPLIT_EXCLUDE_APPS, adding new ones before removing old ones.
apply_split_exclusions() {
    resolve_split_exclusions
    for ipt in iptables ip6tables; do
        for uid in $SKIP_UIDS; do
            case " $SKIP_UIDS_APPLIED " in *" $uid "*) continue ;; esac
            $ipt -t mangle -I $CHAIN 1 $SKIP_MATCH "$uid" -j RETURN
        done
        for uid in $SKIP_UIDS_APPLIED; do
            case " $SKIP_UIDS " in *" $uid "*) continue ;; esac
            $ipt -t mangle -D $CHAIN $SKIP_MATCH "$uid" -j RETURN 2>/dev/null
        done
    done
    SKIP_UIDS_APPLIED="$SKIP_UIDS"
}

# Upgrade cleanup: v3.6 jumped to tshield_out from POSTROUTING for rmnet+
# only; tshield_wan now covers every upstream interface.
for ipt in iptables ip6tables; do
    $ipt -t mangle -D POSTROUTING -o rmnet+ -j $CHAIN 2>/dev/null
done
setup_queue_rules

# HTTP/3 (QUIC over UDP 443) can't be TCP-split, so DPI sees its SNI.
# With BLOCK_QUIC (and TCP_SPLIT) on, outgoing UDP 443 is rejected with an
# ICMP error so browsers fall back to TCP immediately (DROP only if REJECT
# is unavailable, which makes them wait for a timeout instead).
QUIC_CHAIN=tshield_quic
want_quic_block() {
    conf_enabled BLOCK_QUIC 0 && conf_enabled TCP_SPLIT 1
}
set_quic_block() {
    for ipt in iptables ip6tables; do
        for hook in FORWARD OUTPUT; do
            $ipt -D $hook -j $QUIC_CHAIN 2>/dev/null
        done
        $ipt -F $QUIC_CHAIN 2>/dev/null
        $ipt -X $QUIC_CHAIN 2>/dev/null
        [ "$1" = 1 ] || continue
        $ipt -N $QUIC_CHAIN
        $ipt -A $QUIC_CHAIN -p udp --dport 443 -j REJECT 2>/dev/null ||
            $ipt -A $QUIC_CHAIN -p udp --dport 443 -j DROP
        for hook in FORWARD OUTPUT; do
            $ipt -I $hook -j $QUIC_CHAIN
        done
    done
}
if want_quic_block; then QUIC_BLOCKED=1; else QUIC_BLOCKED=0; fi
set_quic_block "$QUIC_BLOCKED"

# 6. TCP MSS Clamping to PMTU
iptables -t mangle -C FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -t mangle -A FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

# 7. DNS redirection / proxy protection: set up in section 4, before the
# daemon starts listening (see setup_dns_rules).

# 8. Daemon Watchdog, Hotspot-Aware QoS, Power Saver Guard & Low-Latency Tuning
# Honors BUFFERBLOAT_QOS, WIFI_POWER_SAVE_LOCK and TCP_LOW_LATENCY from
# config.conf (re-read every tick, so WebUI changes apply within seconds).
# Changes are applied only when the hotspot state, the interface set or a
# setting changes, and exactly what was applied is undone. Shell builtins
# only on the hot path, so the loop costs almost nothing while idle.
# TCP low-latency sysctls: "path value" pairs; originals saved for undo.
LL_SETTINGS="net/ipv4/tcp_slow_start_after_idle:0 net/ipv4/tcp_notsent_lowat:16384 net/ipv4/tcp_autocorking:0"
LL_ORIGINALS=""
for kv in $LL_SETTINGS; do
    path="/proc/sys/${kv%%:*}"
    [ -f "$path" ] && read -r orig < "$path" && LL_ORIGINALS="$LL_ORIGINALS ${kv%%:*}:$orig"
done

apply_sysctls() {
    for kv in $1; do
        [ -f "/proc/sys/${kv%%:*}" ] && echo "${kv#*:}" > "/proc/sys/${kv%%:*}" 2>/dev/null
    done
}

# Sets TETHER_IFACES (downstream links present) and WIFI_IFACES (Wi-Fi only).
scan_ifaces() {
    TETHER_IFACES=""
    WIFI_IFACES=""
    for path in /sys/class/net/*; do
        name="${path##*/}"
        case "$name" in
            wlan*|swlan*|ap*|softap*) TETHER_IFACES="$TETHER_IFACES $name"; WIFI_IFACES="$WIFI_IFACES $name" ;;
            p2p*|wigig*|rndis*|ncm*|usb*|bt-pan*|eth*) TETHER_IFACES="$TETHER_IFACES $name" ;;
        esac
    done
}

# qos_attach IFACE: puts fq_codel on IFACE (hotspot links only). A
# multi-queue link (root "mq") keeps mq and gets fq_codel on each queue, so
# per-queue flow control still works; others get it as the root.
# Undo is "tc qdisc del dev IFACE root", which restores the kernel default.
qos_attach() {
    case "$(tc qdisc show dev "$1" root 2>/dev/null)" in
        "qdisc mq "*)
            ok=1
            for c in $(tc class show dev "$1" 2>/dev/null | sed -n 's/^class mq \([0-9a-f]*:[0-9a-f]*\) .*/\1/p'); do
                tc qdisc replace dev "$1" parent "$c" fq_codel 2>/dev/null || ok=0
            done
            [ "$ok" = 1 ] ;;
        *) tc qdisc replace dev "$1" root fq_codel 2>/dev/null ;;
    esac
}

CONF_STAMP="$MODDIR/.config_applied"
: > "$CONF_STAMP"
# packages.list changes when an app is installed, updated or removed.
PKG_STAMP="$MODDIR/.packages_applied"
: > "$PKG_STAMP"

(
    applied=""      # state fingerprint last applied
    qos_ifaces=""   # interfaces we attached fq_codel to
    psl_ifaces=""   # interfaces we disabled Wi-Fi power save on
    low_latency=""
    while true; do
        # Watchdog: the daemon exits on unrecoverable queue errors (and could
        # crash); restart it so TTL fixing and DNS don't silently stop.
        # At most one restart per tick, so a crash loop can't spin the CPU.
        pidof tether_shield >/dev/null || start_daemon
        # Follows DOH_LOCAL / DOH_ENABLED and whether the daemon is up.
        apply_local_dns

        # TTL engine switched (eBPF attached, or fell back / turned off):
        # rebuild the queue rules to match.
        read_ttl_engine
        if [ "$engine" != "$TTL_ENGINE_ACTIVE" ]; then
            TTL_ENGINE_ACTIVE="$engine"
            setup_queue_rules
        fi

        # config.conf changed (WebUI save or manual edit): keep iptables, the
        # kernel default TTL and the daemon in sync with it.
        if [ "$CONF" -nt "$CONF_STAMP" ]; then
            : > "$CONF_STAMP"
            : > "$PKG_STAMP"
            apply_split_exclusions
            old_ttl="$TTL"
            old_queue="$QUEUE"
            read_net_settings
            if [ "$TTL" != "$old_ttl" ] || [ "$QUEUE" != "$old_queue" ]; then
                apply_default_ttl
                setup_queue_rules
            fi
            if want_quic_block; then want_quic=1; else want_quic=0; fi
            if [ "$want_quic" != "$QUIC_BLOCKED" ]; then
                set_quic_block "$want_quic"
                QUIC_BLOCKED="$want_quic"
            fi
            if [ "$QUEUE" != "$old_queue" ]; then
                # Bound queues can't change live; restart onto the new range.
                killall -9 tether_shield 2>/dev/null
                start_daemon
            else
                # Daemon re-reads config.conf; no restart, so no window in
                # which packets bypass TTL fixing.
                for pid in $(pidof tether_shield); do kill -HUP "$pid"; done
            fi
        fi

        # An excluded app installed (or reinstalled) after boot.
        if [ "$PACKAGES_LIST" -nt "$PKG_STAMP" ]; then
            : > "$PKG_STAMP"
            apply_split_exclusions
        fi

        if conf_enabled TCP_LOW_LATENCY 1; then want_ll=1; else want_ll=0; fi
        if [ "$want_ll" != "$low_latency" ]; then
            if [ "$want_ll" = 1 ]; then apply_sysctls "$LL_SETTINGS"; else apply_sysctls "$LL_ORIGINALS"; fi
            low_latency="$want_ll"
        fi

        nat_rules="$(iptables -t nat -S tetherctrl_nat_POSTROUTING 2>/dev/null)"
        case "$nat_rules" in
            *MASQUERADE*) active=1 ;;
            *) active=0 ;;
        esac
        if conf_enabled BUFFERBLOAT_QOS 1; then qos=1; else qos=0; fi
        if conf_enabled WIFI_POWER_SAVE_LOCK 1; then psl=1; else psl=0; fi
        scan_ifaces
        state="$active|$qos|$psl|$TETHER_IFACES"

        if [ "$state" != "$applied" ]; then
            for i in $qos_ifaces; do tc qdisc del dev "$i" root 2>/dev/null; done
            for i in $psl_ifaces; do iw dev "$i" set power_save on 2>/dev/null; done
            qos_ifaces=""
            psl_ifaces=""
            if [ "$active" = 1 ]; then
                if [ "$qos" = 1 ]; then
                    # Several clients share the hotspot links, so they get
                    # fair queueing. The cellular uplink does not: its
                    # transmit queue stalls for 100 ms and more while the
                    # modem waits for an uplink grant, and codel takes that
                    # for congestion and drops packets that were fine.
                    for i in $TETHER_IFACES; do
                        case " $qos_ifaces " in *" $i "*) continue ;; esac
                        qos_attach "$i" && qos_ifaces="$qos_ifaces $i"
                    done
                fi
                if [ "$psl" = 1 ]; then
                    for i in $WIFI_IFACES; do
                        iw dev "$i" set power_save off 2>/dev/null && psl_ifaces="$psl_ifaces $i"
                    done
                fi
            fi
            applied="$state"
        fi
        sleep "$LOOP_INTERVAL"
    done
) </dev/null >/dev/null 2>&1 &
