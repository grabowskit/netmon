#!/bin/bash
# Installs the netmon web dashboard as a per-user launchd agent (no sudo).
# Safe to rerun. Listens on the Mac mini's LAN on port 8088 by default.
set -e

WEB_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$WEB_DIR/.." && pwd)"
LABEL="local.netmon-web"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
HOST="${NETMON_WEB_HOST:-0.0.0.0}"
PORT="${NETMON_WEB_PORT:-8088}"

case "$ROOT_DIR" in
  "$HOME/Desktop"*|"$HOME/Documents"*|"$HOME/Downloads"*)
    echo "Move this folder out of Desktop/Documents/Downloads first (for example to ~/dev/netmon)."
    exit 1 ;;
esac

mkdir -p "$HOME/Library/LaunchAgents" "$ROOT_DIR/logs"

VENV="$WEB_DIR/.venv"
if [ ! -x "$VENV/bin/python" ]; then
  echo "Creating virtualenv at $VENV ..."
  python3 -m venv "$VENV"
fi
"$VENV/bin/pip" install --quiet --upgrade pip
"$VENV/bin/pip" install --quiet -r "$WEB_DIR/requirements.txt"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>WorkingDirectory</key><string>$ROOT_DIR</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>NETMON_DIR</key><string>$ROOT_DIR</string>
    <key>NETMON_DB</key><string>$WEB_DIR/netmon.db</string>
  </dict>
  <key>ProgramArguments</key>
  <array>
    <string>$VENV/bin/uvicorn</string>
    <string>web.app:app</string>
    <string>--host</string>
    <string>$HOST</string>
    <string>--port</string>
    <string>$PORT</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>SoftResourceLimits</key>
  <dict>
    <key>NumberOfFiles</key><integer>4096</integer>
  </dict>
  <key>StandardOutPath</key><string>$ROOT_DIR/logs/web-launchd.log</string>
  <key>StandardErrorPath</key><string>$ROOT_DIR/logs/web-launchd.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
for _ in 1 2 3 4 5; do
  launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1 || break
  sleep 1
done
launchctl enable "gui/$(id -u)/$LABEL" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"

echo "netmon web installed and running on http://$(hostname -s).local:$PORT (and http://127.0.0.1:$PORT)"
