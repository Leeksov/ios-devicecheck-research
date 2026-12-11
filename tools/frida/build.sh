#!/bin/sh
# Frida 17 has no built-in ObjC bridge: agents import frida-objc-bridge and must be bundled.
set -e; cd "$(dirname "$0")"; npm install --silent
for a in agent_daemon agent_app agent_iokit agent_mad agent_issue; do npx frida-compile $a.js -o $a.bundle.js -c; done
