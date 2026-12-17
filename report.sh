#!/bin/bash
# report.sh: one-day summary of watched devices and notable events.
#   bash report.sh              # today
#   bash report.sh 2026-12-17   # a given day
# A "drop" is a run of misses at least WATCH_DOWN_AFTER cycles long (default 2).

DIR="$(cd "$(dirname "$0")" && pwd)"
DAY="${1:-$(date +%Y-%m-%d)}"
WATCH_DOWN_AFTER=2
[ -f "$DIR/netmon.conf" ] && . "$DIR/netmon.conf"

DCSV="$DIR/logs/devices-$DAY.csv"
EVENTS="$DIR/logs/events.log"

echo "netmon report for $DAY"
echo

if [ -f "$DCSV" ]; then
  echo "== Watched devices"
  # Sort by device then time so each device's samples are contiguous.
  tail -n +2 "$DCSV" | sort -t, -k2,2 -k1,1 | awk -F, -v need="$WATCH_DOWN_AFTER" -v iv="${INTERVAL:-10}" '
    function close_run(   len) {
      if (run >= need) {
        drops[dev]++
        len = run
        if (len > longest[dev]) longest[dev] = len
        if (nwin[dev] < 15) { nwin[dev]++; win[dev, nwin[dev]] = substr(run_start, 12, 8) " (" run " missed)" }
      }
      run = 0
    }
    {
      if ($2 != dev) { if (dev != "") close_run(); dev = $2; order[++ndev] = dev; host[dev] = $3 }
      total[dev]++
      if ($4 == "") { miss[dev]++; if (run == 0) run_start = $1; run++ }
      else {
        close_run(); ok[dev]++; sum[dev] += $4
        if ($4 + 0 > max[dev]) max[dev] = $4 + 0
      }
    }
    END {
      if (dev != "") close_run()
      for (i = 1; i <= ndev; i++) {
        d = order[i]
        pct = total[d] ? 100 * ok[d] / total[d] : 0
        avg = ok[d] ? sum[d] / ok[d] : 0
        printf "%-18s %-16s reachable %5.1f%%  drops %3d  longest %4ds  avg %5.1f ms  max %6.1f ms\n", \
          d, host[d], pct, drops[d] + 0, longest[d] * iv, avg, max[d]
        for (j = 1; j <= nwin[d]; j++) printf "    dropped at %s\n", win[d, j]
        if (drops[d] > nwin[d]) printf "    ...and %d more\n", drops[d] - nwin[d]
      }
    }'
  echo
else
  echo "(no device log for $DAY: set WATCH_DEVICES in netmon.conf)"
  echo
fi

echo "== Events"
if [ -f "$EVENTS" ]; then
  grep "^$DAY " "$EVENTS" | grep -E "DEVICE_|LINK_LOCAL|OUTAGE_|LAN_HOST_|DECO_RADIO|DECO_CLIENT_MOVED|GAP|START" || echo "(none)"
else
  echo "(no events log)"
fi

WCSV="$DIR/logs/deco-wifi-$DAY.csv"
if [ -f "$WCSV" ]; then
  echo
  echo "== Main Deco Wi-Fi handshakes by radio (started / finished)"
  tail -n +2 "$WCSV" | awk -F, '{s[$3]+=$4; f[$3]+=$5; d[$3]+=$6; if ($7 != "") { n = split($7, m, ";"); for (i = 1; i <= n; i++) stuck[$3, m[i]] = 1 } }
    END { for (r in s) { printf "%-6s started %5d  finished %5d  disconnects %5d  stuck clients:", r, s[r], f[r], d[r];
          for (k in stuck) { split(k, p, SUBSEP); if (p[1] == r) printf " %s", p[2] } print "" } }' | sort
fi
