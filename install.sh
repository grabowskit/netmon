#!/bin/bash
# Installs netmon as a per-user launchd agent (no sudo). Safe to rerun.
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
LABEL="local.netmon"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"

case "$DIR" in
  "$HOME/Desktop"*|"$HOME/Documents"*|"$HOME/Downloads"*)
    echo "Move this folder out of Desktop/Documents/Downloads first (for example to ~/dev/netmon)."
    echo "macOS blocks background agents from reading those folders."
    exit 1 ;;
esac

mkdir -p "$HOME/Library/LaunchAgents" "$DIR/logs"

if [ ! -f "$DIR/netmon.conf" ] && [ -f "$DIR/netmon.conf.example" ]; then
  cp "$DIR/netmon.conf.example" "$DIR/netmon.conf"
  echo "Created netmon.conf from netmon.conf.example. Edit it for your network, then rerun."
fi
[ -f "$DIR/netmon.conf" ] && chmod 600 "$DIR/netmon.conf"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/caffeinate</string>
    <string>-i</string>
    <string>/bin/bash</string>
    <string>$DIR/netmon.sh</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$DIR/logs/launchd.log</string>
  <key>StandardErrorPath</key><string>$DIR/logs/launchd.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"

sleep 12
echo "netmon installed and running. Latest events:"
tail -5 "$DIR/logs/events.log" 2>/dev/null || echo "(no events yet, check $DIR/logs/launchd.log)"
echo
echo "Latest sample:"
tail -1 "$DIR"/logs/netmon-*.csv 2>/dev/null

# macOS (13+) can block login agents in System Settings. A blocked agent runs
# now but will not start again after a reboot or logout. Warn if so.
if command -v sfltool >/dev/null 2>&1; then
  if sfltool dumpbtm 2>/dev/null | grep -B8 "LaunchAgents/$LABEL.plist" | grep -q "Disposition:.*disallowed"; then
    echo
    echo "WARNING: macOS is blocking netmon from starting at login."
    echo "  Open System Settings > General > Login Items & Extensions, and under"
    echo "  'Allow in the Background' turn on the item named caffeinate (or"
    echo "  'Unknown Developer'). Until then netmon stops after every reboot."
  fi
fi
