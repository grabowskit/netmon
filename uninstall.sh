#!/bin/bash
# Stops netmon and removes the launchd agent. Logs are left in place.
LABEL="local.netmon"
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/$LABEL.plist"
echo "netmon stopped and removed."
