#!/bin/sh
set -eu
cd "$(dirname "$0")"
export GATE_DOMAIN="${GATE_DOMAIN:-gate.example.org}"
export GATE_WATCH=true
export GATE_WEB_ONLY=true
npm ci --ignore-scripts
npm run build
printf 'Watching /catalog without blocking requests. Set GATE_DOMAIN to the hostname on your TLS proxy.\n'
exec node dist/server.js
