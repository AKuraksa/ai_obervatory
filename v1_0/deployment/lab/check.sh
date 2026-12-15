#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
for f in *.sh; do bash -n "$f"; done
for f in *.cjs *.js runtime/*.cjs runtime/sensor/*.js; do node --check "$f"; done
node selftest.cjs
bash check-cert.sh
