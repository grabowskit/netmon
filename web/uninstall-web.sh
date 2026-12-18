#!/bin/bash
# Removes the netmon web launchd agent; leaves logs and SQLite DB intact.
set -e
LABEL="local.netmon-web"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
rm -f "$PLIST"
echo "Removed $LABEL."
