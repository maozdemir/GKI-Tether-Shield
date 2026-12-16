SKIPUNZIP=0

# --- language ---
# The phone's language (Settings), else the one it shipped with.
LANG_TAG="$(getprop persist.sys.locale)"
[ -n "$LANG_TAG" ] || LANG_TAG="$(getprop ro.product.locale)"
# say ENGLISH TURKISH, then a short pause so each step can be read as it
# appears (only in the root manager app; recovery installs go straight on)
say() {
    case "$LANG_TAG" in tr|tr-*|tr_*) ui_print "$2" ;; *) ui_print "$1" ;; esac
    [ "$BOOTMODE" != true ] || sleep 0.2 2>/dev/null
    return 0
}
# --- end language ---

# The root manager already prints the module's name and author (from
# module.prop) in a title box; only a picture and the version are added here.
# show_art DELAY: print the lines from stdin one at a time, DELAY seconds
# apart, so the picture builds up (the install screen can only add lines).
# A line with just "~" is a pause between pictures. A sleep without
# fractions fails at once and the picture just shows. In recovery, ui_print
# goes through "echo -e", which would eat backslashes, so the art is only
# drawn when installing from the root manager app, where printf keeps it as is.
show_art() {
    if [ "$BOOTMODE" != true ]; then cat >/dev/null; return 0; fi
    while IFS= read -r line; do
        if [ "$line" = "~" ]; then
            echo
            sleep 0.3 2>/dev/null
            continue
        fi
        printf '%s\n' "$line"
        sleep "$1" 2>/dev/null
    done
    echo
}

echo
show_art 0.06 <<'SHIELD'
 _________________________
|                         |
|        ((( o )))        |
|                         |
|       T E T H E R       |
|       S H I E L D       |
 \                       /
  \   TTL - DPI - DoH   /
   \                   /
    '.               .'
      '-.         .-'
         '-.   .-'
            '-'
SHIELD
# Hello in a few languages, Turkish first.
show_art 0.04 <<'HELLO'
 ____            ___
/\  _`\         /\_ \
\ \,\L\_\     __\//\ \      __      ___ ___
 \/_\__ \   /'__`\\ \ \   /'__`\  /' __` __`\
   /\ \L\ \/\  __/ \_\ \_/\ \L\.\_/\ \/\ \/\ \
   \ `\____\ \____\/\____\ \__/.\_\ \_\ \_\ \_\
    \/_____/\/____/\/____/\/__/\/_/\/_/\/_/\/_/
~
 __  __          ___    ___
/\ \/\ \        /\_ \  /\_ \
\ \ \_\ \     __\//\ \ \//\ \     ___
 \ \  _  \  /'__`\\ \ \  \ \ \   / __`\
  \ \ \ \ \/\  __/ \_\ \_ \_\ \_/\ \L\ \
   \ \_\ \_\ \____\/\____\/\____\ \____/
    \/_/\/_/\/____/\/____/\/____/\/___/
~
 __  __          ___
/\ \/\ \        /\_ \
\ \ \_\ \    ___\//\ \      __
 \ \  _  \  / __`\\ \ \   /'__`\
  \ \ \ \ \/\ \L\ \\_\ \_/\ \L\.\_
   \ \_\ \_\ \____//\____\ \__/.\_\
    \/_/\/_/\/___/ \/____/\/__/\/_/
~
 ____
/\  _`\    __
\ \ \/\_\ /\_\     __      ___
 \ \ \/_/_\/\ \  /'__`\   / __`\
  \ \ \L\ \\ \ \/\ \L\.\_/\ \L\ \
   \ \____/ \ \_\ \__/.\_\ \____/
    \/___/   \/_/\/__/\/_/\/___/
~
 __  __            ___    ___
/\ \/\ \          /\_ \  /\_ \
\ \ \_\ \     __  \//\ \ \//\ \     ___
 \ \  _  \  /'__`\  \ \ \  \ \ \   / __`\
  \ \ \ \ \/\ \L\.\_ \_\ \_ \_\ \_/\ \L\ \
   \ \_\ \_\ \__/.\_\/\____\/\____\ \____/
    \/_/\/_/\/__/\/_/\/____/\/____/\/___/
~
 ____              ___             __
/\  _`\           /\_ \           /\ \__
\ \,\L\_\     __  \//\ \    __  __\ \ ,_\
 \/_\__ \   /'__`\  \ \ \  /\ \/\ \\ \ \/
   /\ \L\ \/\ \L\.\_ \_\ \_\ \ \_\ \\ \ \_
   \ `\____\ \__/.\_\/\____\\ \____/ \ \__\
    \/_____/\/__/\/_/\/____/ \/___/   \/__/
~
 ____                             __
/\  _`\        __                /\ \__
\ \ \L\ \_ __ /\_\  __  __     __\ \ ,_\
 \ \ ,__/\`'__\/\ \/\ \/\ \  /'__`\ \ \/
  \ \ \/\ \ \/ \ \ \ \ \_/ |/\  __/\ \ \_
   \ \_\ \ \_\  \ \_\ \___/ \ \____\\ \__\
    \/_/  \/_/   \/_/\/__/   \/____/ \/__/
~
 __  __
/\ \/\ \
\ \ `\\ \     __      ___ ___      __
 \ \ , ` \  /'__`\  /' __` __`\  /'__`\
  \ \ \`\ \/\ \L\.\_/\ \/\ \/\ \/\ \L\.\_
   \ \_\ \_\ \__/.\_\ \_\ \_\ \_\ \__/.\_\
    \/_/\/_/\/__/\/_/\/_/\/_/\/_/\/__/\/_/
                             __
                            /\ \__
                        ____\ \ ,_\    __
                       /',__\\ \ \/  /'__`\
                      /\__, `\\ \ \_/\  __/
                      \/\____/ \ \__\ \____\
                       \/___/   \/__/\/____/
HELLO
VERSION="$(sed -n 's/^version=//p' "$MODPATH/module.prop" | head -n1)"
say "- Version ${VERSION:-unknown}" \
    "- Sürüm ${VERSION:-unknown}"

say "- Setting up permissions..." \
    "- İzinler ayarlanıyor..."
set_perm "$MODPATH/tether_shield" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/system/bin/ttlshield" 0 0 0755

# Updates are installed as a fresh module directory, which would reset the
# user's settings to the shipped defaults. Carry the live config over; keys
# added in newer versions fall back to their defaults when missing.
OLD_CONF="/data/adb/modules/${MODID:-gki_hotspot_shield}/config.conf"
if [ -f "$OLD_CONF" ] && [ "$OLD_CONF" != "$MODPATH/config.conf" ]; then
    say "- Keeping your existing settings..." \
        "- Mevcut ayarlarınız korunuyor..."
    cp -f "$OLD_CONF" "$MODPATH/config.conf"
    set_perm "$MODPATH/config.conf" 0 0 0644
fi

# set_conf KEY VALUE: set KEY in the new config.conf, adding it if missing.
set_conf() {
    if grep -q "^$1=" "$MODPATH/config.conf"; then
        sed -i "s/^$1=.*/$1=$2/" "$MODPATH/config.conf"
    else
        [ -z "$(tail -c 1 "$MODPATH/config.conf")" ] || echo >> "$MODPATH/config.conf"
        echo "$1=$2" >> "$MODPATH/config.conf"
    fi
}

# Pick the TTL engine for this phone on every install and update. The self
# test never touches the real network: it checks the eBPF program in the
# kernel's test runner and on a throwaway virtual interface pair. The daemon
# still falls back to NFQUEUE on its own if eBPF fails later.
say "- Testing the in-kernel (eBPF) TTL engine..." \
    "- Çekirdek içi (eBPF) TTL motoru test ediliyor..."
if ST="$("$MODPATH/tether_shield" ebpf-selftest 2>&1)"; then
    set_conf TTL_ENGINE ebpf
    say "  Works on this phone: TTL is fixed in the kernel (eBPF)" \
        "  Bu telefonda çalışıyor: TTL çekirdekte (eBPF) düzeltilecek"
else
    set_conf TTL_ENGINE nfqueue
    say "  Not available here, using NFQUEUE:" \
        "  Burada kullanılamıyor, NFQUEUE kullanılacak:"
    ui_print "  $(echo "$ST" | tail -n 1 | cut -c 1-160)"
fi

say "- Installing mini config companion app (zero drawer icon)..." \
    "- Ayar uygulaması kuruluyor (uygulama çekmecesinde simge yok)..."
if [ -f "$MODPATH/HotspotShieldManager.apk" ]; then
    APK="$MODPATH/HotspotShieldManager.apk"
    if ! pm install -r "$APK" >/dev/null 2>&1; then
        # Usually a signing-key change (builds without the release key are
        # signed with a fresh key): Android refuses the update, so reinstall.
        # The app keeps no data; the daemon re-reads its new UID on its own.
        pm uninstall com.alperozd.hotspotshield >/dev/null 2>&1
        pm install "$APK" >/dev/null 2>&1 ||
            say "! Companion app install failed; use the browser dashboard instead" \
                "! Uygulama kurulamadı; bunun yerine tarayıcı panelini kullanın"
    fi
    cmd appops set com.alperozd.hotspotshield 10021 allow 2>/dev/null
    cmd appops set com.alperozd.hotspotshield 10022 allow 2>/dev/null
    cmd appops set com.alperozd.hotspotshield 10008 allow 2>/dev/null
    cmd appops set com.alperozd.hotspotshield SYSTEM_ALERT_WINDOW allow 2>/dev/null
fi

# v3.5 and earlier kept stats in the shell-writable /data/local/tmp
rm -f /data/local/tmp/ttlfixer_stats.json

# On an update the installed version's service.sh loop (started at boot)
# keeps running; starting a second one here would run two loops and two
# daemons fighting over the same ports. Leave it running until the reboot
# that applies the update (a disabled module stays off, as its owner chose).
# Only a fresh install starts right away.
LIVE_MOD="/data/adb/modules/${MODID:-gki_hotspot_shield}"
if [ "$LIVE_MOD" != "$MODPATH" ] && [ -d "$LIVE_MOD" ]; then
    say "- Installation completed! Reboot to apply the update" \
        "- Kurulum tamamlandı! Güncelleme için yeniden başlatın"
    say "  (the installed version stays as it is until then)." \
        "  (o zamana kadar kurulu sürüm olduğu gibi kalır)."
else
    say "- Starting the service..." \
        "- Servis başlatılıyor..."
    killall -9 nfqttl tether_shield 2>/dev/null
    nohup sh "$MODPATH/service.sh" </dev/null >/dev/null 2>&1 &
    say "- Installation completed successfully!" \
        "- Kurulum başarıyla tamamlandı!"
fi
