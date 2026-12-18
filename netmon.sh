#!/bin/bash
# netmon: probes each network hop separately so an outage can be pinned to a layer.
# macOS only (uses BSD ping/route/ipconfig flags). Bash 3.2 compatible.
#
# Layers probed every cycle, in parallel:
#   1. default gateway (main Deco LAN IP)        -> is the router alive on the LAN?
#   2. extra LAN hosts (satellite Decos, NAS)    -> is the mesh / switching alive?
#   3. first ISP hop past the router             -> is the WAN link alive?
#   4. public IPs (1.1.1.1 / 8.8.8.8 / 9.9.9.9)  -> is routing to the internet alive?
#   5. DNS via the router and DNS direct         -> is it only the router's DNS proxy?
#   6. one HTTPS request                         -> does a real app-level request work?
#   7. watched client devices (WATCH_DEVICES)    -> do Wi-Fi clients stay connected?
#      plus a scan for clients that fell back to a self-assigned 169.254 address
#   8. TP-Link Deco only (DECO_PASSWORD set): every DECO_INTERVAL seconds,
#      deco.py --poll logs which node each client is on and whether each
#      radio is finishing Wi-Fi handshakes

PATH=/usr/sbin:/sbin:/usr/bin:/bin
DIR="$(cd "$(dirname "$0")" && pwd)"
LOGDIR="$DIR/logs"
INCDIR="$DIR/incidents"
TMP="$DIR/.state"
mkdir -p "$LOGDIR" "$INCDIR" "$TMP"

# Defaults, overridable in netmon.conf
INTERVAL=10
PUBLIC_IPS="1.1.1.1 8.8.8.8 9.9.9.9"
LAN_HOSTS=""
WAN_HOP=""
DIRECT_DNS="1.1.1.1"
HTTP_URL="https://www.apple.com/library/test/success.html"
HTTP_URL2="https://www.google.com/generate_204"
TCP_TARGET="1.1.1.1"
TRACK_PUBLIC_IP=1
ISP_DNS=""
WATCH_DEVICES=""
WATCH_DOWN_AFTER=2
WATCH_LINK_LOCAL=1
DECO_PASSWORD=""
DECO_INTERVAL=180
SPEEDTEST_INTERVAL=3600
[ -f "$DIR/netmon.conf" ] && . "$DIR/netmon.conf"

EVENTS="$LOGDIR/events.log"

event() {
  echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >> "$EVENTS"
}

probe_ping() {
  # writes round-trip ms (empty on failure) to $TMP/p_<host>
  ping -n -c 1 -t 2 "$1" 2>/dev/null \
    | sed -n 's/.*time=\([0-9.]*\).*/\1/p' | head -1 > "$TMP/p_$1"
}

probe_dns() {
  # $1 = label, $2 = server. Unique name each time so the router cannot answer
  # from cache: an NXDOMAIN still proves the full upstream path works.
  if dig +time=2 +tries=1 @"$2" "nm$(date +%s)$RANDOM.example.com" A 2>/dev/null \
      | grep -Eq 'status: (NOERROR|NXDOMAIN)'; then
    echo 1 > "$TMP/d_$1"
  else
    echo 0 > "$TMP/d_$1"
  fi
}

probe_http() {
  # $1 = output file, $2 = url
  curl -s -o /dev/null -m 4 -w '%{http_code} %{time_total}' "$2" > "$TMP/$1" 2>/dev/null
}

probe_tcp() {
  # bare TCP handshake to port 443, no TLS or HTTP: tests whether the router
  # can open a new connection at all
  if nc -z -G 3 -w 3 "$TCP_TARGET" 443 >/dev/null 2>&1; then
    echo 1 > "$TMP/t"
  else
    echo 0 > "$TMP/t"
  fi
}

http_ok_of() {
  case "$1" in 2*|3*) echo 1 ;; *) echo 0 ;; esac
}

readf() {
  [ -f "$1" ] && cat "$1"
}

watch_targets() {
  # WATCH_DEVICES="label=host label2=host2" -> prints the hosts
  for pair in $WATCH_DEVICES; do echo "${pair#*=}"; done
}

check_watched() {
  # $1 = ts, $2 = epoch. One row per device per cycle in devices-<date>.csv;
  # DEVICE_DOWN after WATCH_DOWN_AFTER misses in a row, DEVICE_UP on return.
  dcsv="$LOGDIR/devices-$(date +%Y-%m-%d).csv"
  [ -f "$dcsv" ] || echo "ts,device,host,ms" > "$dcsv"
  for pair in $WATCH_DEVICES; do
    label="${pair%%=*}"; host="${pair#*=}"
    ms=$(readf "$TMP/p_$host")
    echo "$1,$label,$host,$ms" >> "$dcsv"
    cf="$TMP/w_$label"; sf="$TMP/ws_$label"
    n=$(readf "$cf"); n=${n:-0}
    if [ -n "$ms" ]; then
      if [ "$n" -ge "$WATCH_DOWN_AFTER" ]; then
        since=$(readf "$sf"); since=${since:-$2}
        event "DEVICE_UP $label $host (was unreachable for ~$(($2 - since))s)"
      fi
      echo 0 > "$cf"
    else
      [ "$n" -eq 0 ] && echo "$2" > "$sf"
      n=$((n + 1)); echo "$n" > "$cf"
      [ "$n" -eq "$WATCH_DOWN_AFTER" ] && event "DEVICE_DOWN $label $host"
    fi
  done
}

scan_link_local() {
  # A client that joins Wi-Fi but gets no DHCP lease picks a 169.254.x.x
  # address. When it announces that address, it shows up in our ARP table.
  # Log each new MAC/address pair once; repeats mean DHCP is failing for it.
  seen="$TMP/link_local_seen"; touch "$seen"
  arp -an 2>/dev/null | awk '$2 ~ /^\(169\.254\./ && $4 ~ /:/ {gsub(/[()]/,"",$2); print $4" "$2}' | sort -u |
  while read mac ip; do
    if ! grep -qx "$mac $ip" "$seen"; then
      echo "$mac $ip" >> "$seen"
      event "LINK_LOCAL $mac $ip (client has no DHCP lease)"
    fi
  done
}

capture() {
  # $1 = label, $2 = gateway, $3 = interface. Snapshot of everything useful.
  f="$INCDIR/$(date +%Y%m%d-%H%M%S)-$1.txt"
  {
    echo "### $1 at $(date)"
    echo "### gateway=$2 iface=$3"
    echo; echo "### ifconfig";            ifconfig "$3"
    echo; echo "### DHCP lease";          ipconfig getpacket "$3"
    echo; echo "### routes";              netstat -rn -f inet | head -25
    echo; echo "### resolvers";           scutil --dns | head -40
    echo; echo "### arp table";           arp -an
    echo; echo "### ping gateway x5";     ping -n -c 5 -t 6 "$2"
    echo; echo "### router web UI alive?"; curl -sI -m 4 "http://$2/" | head -5
    echo; echo "### dig via router";      dig +time=2 +tries=1 @"$2" apple.com A
    echo; echo "### dig direct";          dig +time=2 +tries=1 @"$DIRECT_DNS" apple.com A
    for s in $ISP_DNS; do
      echo; echo "### dig via ISP resolver $s"; dig +time=2 +tries=1 @"$s" apple.com A
    done
    for u in "$HTTP_URL" "$HTTP_URL2"; do
      echo; echo "### curl timings $u"
      curl -s -o /dev/null -m 6 -w 'code=%{http_code} ip=%{remote_ip} dns=%{time_namelookup} tcp=%{time_connect} tls=%{time_appconnect} total=%{time_total}\n' "$u"
    done
    echo; echo "### tcp connect $TCP_TARGET:443 and 9.9.9.9:443"
    nc -vz -G 3 -w 3 "$TCP_TARGET" 443; nc -vz -G 3 -w 3 9.9.9.9 443
    echo; echo "### this Mac's open TCP connections by state"
    netstat -an -p tcp | awk 'NR>2{print $6}' | sort | uniq -c
    echo; echo "### traceroute";          traceroute -n -m 8 -q 1 -w 1 1.1.1.1
  } > "$f" 2>&1
}

discover_wan_hop() {
  # first hop past the gateway that answers ping; cached once found
  [ -n "$WAN_HOP" ] && return
  [ -f "$TMP/wan_hop" ] && { WAN_HOP="$(cat "$TMP/wan_hop")"; return; }
  hop=$(traceroute -n -m 4 -q 1 -w 1 1.1.1.1 2>/dev/null \
        | awk -v gw="$1" '$2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $2 != gw {print $2; exit}')
  if [ -n "$hop" ] && [ "$hop" != "1.1.1.1" ] && ping -n -c 1 -t 2 "$hop" >/dev/null 2>&1; then
    echo "$hop" > "$TMP/wan_hop"
    WAN_HOP="$hop"
    event "INFO first ISP hop discovered: $hop"
  else
    echo "" > "$TMP/wan_hop"
    event "INFO no pingable ISP hop found (hop tried: ${hop:-none}); WAN hop probe disabled"
  fi
}

bad_streak=0
ok_streak=0
in_incident=0
inc_start=0
inc_state=""
last_state=""
last_start=0
last_gw=""
cycle=0
event "START netmon pid $$ interval ${INTERVAL}s"

while :; do
  start=$(date +%s)
  ts=$(date '+%Y-%m-%dT%H:%M:%S')
  cycle=$((cycle + 1))

  if [ "$last_start" -gt 0 ] && [ $((start - last_start)) -gt $((INTERVAL * 4)) ]; then
    event "GAP no samples for $((start - last_start))s (machine asleep or monitor stalled)"
  fi
  last_start=$start

  rt=$(route -n get default 2>/dev/null)
  gw=$(echo "$rt" | awk '/gateway:/{print $2}')
  iface=$(echo "$rt" | awk '/interface:/{print $2}')

  if [ -n "$gw" ] && [ "$gw" != "$last_gw" ]; then
    event "INFO default gateway is $gw on $iface"
    last_gw="$gw"
  fi

  rm -f "$TMP"/p_* "$TMP"/d_* "$TMP/h" "$TMP/h2" "$TMP/t"
  pids=""
  if [ -n "$gw" ]; then
    probe_ping "$gw" & pids="$pids $!"
    if [ -n "$WAN_HOP" ]; then probe_ping "$WAN_HOP" & pids="$pids $!"; fi
    for h in $PUBLIC_IPS $LAN_HOSTS $(watch_targets); do probe_ping "$h" & pids="$pids $!"; done
    probe_dns router "$gw" & pids="$pids $!"
    probe_dns direct "$DIRECT_DNS" & pids="$pids $!"
    probe_http h "$HTTP_URL" & pids="$pids $!"
    probe_http h2 "$HTTP_URL2" & pids="$pids $!"
    probe_tcp & pids="$pids $!"
    wait $pids
  fi

  gw_ms=$(readf "$TMP/p_$gw")
  wan_ms=""
  [ -n "$WAN_HOP" ] && wan_ms=$(readf "$TMP/p_$WAN_HOP")

  pub_total=0; pub_ok=0; pub_csv=""
  for h in $PUBLIC_IPS; do
    pub_total=$((pub_total + 1))
    v=$(readf "$TMP/p_$h")
    [ -n "$v" ] && pub_ok=$((pub_ok + 1))
    pub_csv="$pub_csv,$v"
  done

  dns_r=$(readf "$TMP/d_router"); dns_r=${dns_r:-0}
  dns_d=$(readf "$TMP/d_direct"); dns_d=${dns_d:-0}
  http=$(readf "$TMP/h")
  http_code=$(echo "$http" | awk '{print $1}')
  http_s=$(echo "$http" | awk '{print $2}')
  http_ok=$(http_ok_of "$http_code")
  http2=$(readf "$TMP/h2")
  http2_code=$(echo "$http2" | awk '{print $1}')
  http2_s=$(echo "$http2" | awk '{print $2}')
  http2_ok=$(http_ok_of "$http2_code")
  tcp_ok=$(readf "$TMP/t"); tcp_ok=${tcp_ok:-0}

  # LAN hosts (satellite Decos, NAS): log down/up transitions after 3 misses
  lan_down=""
  for h in $LAN_HOSTS; do
    cf="$TMP/l_$h"
    n=$(readf "$cf"); n=${n:-0}
    if [ -n "$(readf "$TMP/p_$h")" ]; then
      [ "$n" -ge 3 ] && event "LAN_HOST_UP $h (was unreachable for ~$((n * INTERVAL))s)"
      echo 0 > "$cf"
    else
      n=$((n + 1)); echo "$n" > "$cf"
      [ "$n" -eq 3 ] && event "LAN_HOST_DOWN $h"
      lan_down="$lan_down;$h"
    fi
  done
  lan_down=${lan_down#;}

  # Watched client devices (Wi-Fi TVs, laptops, phones). Logged only; they
  # never change the outage state, since a sleeping phone is not an outage.
  if [ -n "$gw" ]; then
    [ -n "$WATCH_DEVICES" ] && check_watched "$ts" "$start"
    [ "$WATCH_LINK_LOCAL" = "1" ] && scan_link_local
  fi

  # Classify. Order matters: lowest broken layer wins.
  if [ -z "$gw" ]; then                                  state=NO_ROUTE
  elif [ -z "$gw_ms" ] && [ "$pub_ok" -eq 0 ]; then      state=LAN_DOWN
  elif [ "$pub_ok" -eq 0 ]; then                         state=WAN_DOWN
  elif [ "$dns_r" -eq 0 ] && [ "$dns_d" -eq 0 ]; then    state=DNS_DOWN
  elif [ "$dns_r" -eq 0 ]; then                          state=DNS_ROUTER_DOWN
  elif [ "$http_ok" -eq 0 ] && [ "$http2_ok" -eq 0 ] && [ "$tcp_ok" -eq 0 ]; then
                                                         state=TCP_FAIL
  elif [ "$http_ok" -eq 0 ] && [ "$http2_ok" -eq 0 ]; then
                                                         state=HTTP_FAIL
  elif [ "$pub_ok" -lt "$pub_total" ] || [ -z "$gw_ms" ] || [ "$dns_d" -eq 0 ] \
       || [ "$http_ok" -eq 0 ] || [ "$http2_ok" -eq 0 ] || [ "$tcp_ok" -eq 0 ]; then
                                                         state=DEGRADED
  else                                                   state=OK
  fi

  csv="$LOGDIR/netmon-$(date +%Y-%m-%d)-v2.csv"
  if [ ! -f "$csv" ]; then
    hdr="ts,state,iface,gateway,gw_ms,wan_hop_ms"
    for h in $PUBLIC_IPS; do hdr="$hdr,ms_$h"; done
    echo "$hdr,dns_router,dns_direct,http_code,http_s,http2_code,http2_s,tcp_443,lan_hosts_down" > "$csv"
  fi
  echo "$ts,$state,$iface,$gw,$gw_ms,$wan_ms$pub_csv,$dns_r,$dns_d,$http_code,$http_s,$http2_code,$http2_s,$tcp_ok,$lan_down" >> "$csv"

  # Incident tracking: 2 bad cycles in a row opens one, 3 good cycles closes it.
  hard_bad=1
  case "$state" in OK|DEGRADED) hard_bad=0 ;; esac

  if [ "$hard_bad" -eq 1 ]; then
    bad_streak=$((bad_streak + 1)); ok_streak=0
    if [ "$in_incident" -eq 0 ] && [ "$bad_streak" -eq 2 ]; then
      in_incident=1; inc_start=$((start - INTERVAL)); inc_state="$state"
      event "OUTAGE_START $state gw_ms=${gw_ms:-fail} wan_hop_ms=${wan_ms:-fail} public_ok=$pub_ok/$pub_total dns_router=$dns_r dns_direct=$dns_d http_apple=${http_code:-none} http_google=${http2_code:-none} tcp_443=$tcp_ok lan_down=${lan_down:-none}"
      capture "start-$state" "$gw" "$iface" &
    elif [ "$in_incident" -eq 1 ] && [ "$state" != "$inc_state" ] && [ "$state" = "$last_state" ]; then
      event "OUTAGE_CHANGE $inc_state -> $state"
      inc_state="$state"
    fi
  else
    ok_streak=$((ok_streak + 1)); bad_streak=0
    if [ "$in_incident" -eq 1 ] && [ "$ok_streak" -eq 3 ]; then
      in_incident=0
      dur=$((start - inc_start - INTERVAL * 2))
      event "OUTAGE_END after ~${dur}s (last failing layer: $inc_state)"
      capture "recovered" "$gw" "$iface" &
    fi
  fi
  last_state="$state"

  # Deco mesh poll, in the background so a slow router never delays sampling
  if [ -n "$DECO_PASSWORD" ] && [ -n "$gw" ] && [ $((cycle % (DECO_INTERVAL / INTERVAL))) -eq 1 ]; then
    /usr/bin/python3 -I "$DIR/deco.py" --poll >> "$LOGDIR/deco-errors.log" 2>&1 &
  fi

  # Periodic Internet bandwidth test (background, only while healthy)
  if [ "$state" = "OK" ] && [ "${SPEEDTEST_INTERVAL:-0}" -gt 0 ] && [ $((cycle % (SPEEDTEST_INTERVAL / INTERVAL))) -eq 1 ]; then
    /usr/bin/python3 -I "$DIR/speedtest_probe.py" >> "$LOGDIR/speedtest-errors.log" 2>&1 &
  fi

  # Housekeeping that only makes sense while healthy
  if [ "$state" = "OK" ]; then
    [ -z "$WAN_HOP" ] && [ ! -f "$TMP/wan_hop" ] && discover_wan_hop "$gw"
    if [ "$TRACK_PUBLIC_IP" = "1" ] && [ $((cycle % 30)) -eq 1 ]; then
      ip=$(curl -s -m 4 https://api.ipify.org 2>/dev/null)
      old=$(readf "$TMP/public_ip")
      if [ -n "$ip" ] && [ "$ip" != "$old" ]; then
        event "INFO public IP is $ip (was ${old:-unknown})"
        echo "$ip" > "$TMP/public_ip"
      fi
    fi
  fi

  elapsed=$(( $(date +%s) - start ))
  [ "$elapsed" -lt "$INTERVAL" ] && sleep $((INTERVAL - elapsed))
done
