#!/bin/bash
# Installs the NOVA Watchman for this Mac user: the app in ~/Applications and a check every 5 minutes while the Mac is on.
# Run again after moving this folder.   bash watchman/install.sh          Remove it:   bash watchman/install.sh remove
# Removing keeps ~/NOVA-watchman, where it remembers what it saw.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
name="com.nova.watchman"
app="$HOME/Applications/NOVA Watchman.app"
plist="$HOME/Library/LaunchAgents/$name.plist"

launchctl bootout "gui/$UID/$name" 2>/dev/null || true
if [ "${1:-}" = "remove" ]; then
  rm -rf "$app" "$plist"
  echo "Removed. What it remembered is still in ~/NOVA-watchman."
  exit 0
fi

mkdir -p "$HOME/Applications" "$HOME/Library/LaunchAgents" "$HOME/NOVA-watchman"
chmod 700 "$HOME/NOVA-watchman"

rm -rf "$app"
sed "s|@HERE@|$here|" "$here/app.applescript" | osacompile -o "$app"
info="$app/Contents/Info.plist"
plutil -replace CFBundleIdentifier -string "$name" "$info"
plutil -replace LSUIElement -bool true "$info"
codesign --force --sign - "$app" 2>/dev/null

cat > "$plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$name</string>
  <key>ProgramArguments</key><array>
    <string>/bin/bash</string><string>-c</string>
    <string>/usr/local/bin/node "$here/watch.mjs" check; if [ -f "\$HOME/NOVA-watchman/notice.txt" ]; then pgrep -qf "$app/Contents/MacOS/" || open -g "$app"; fi</string>
  </array>
  <key>EnvironmentVariables</key><dict><key>PATH</key><string>/usr/local/bin:/usr/bin:/bin</string></dict>
  <key>StartInterval</key><integer>300</integer>
  <key>RunAtLoad</key><true/>
  <key>StandardErrorPath</key><string>$HOME/NOVA-watchman/errors.txt</string>
</dict></plist>
PLIST
plutil -lint -s "$plist"
launchctl bootstrap "gui/$UID" "$plist"
echo "Installed. It checks now and then every 5 minutes. Open \"NOVA Watchman\" to see the report."
