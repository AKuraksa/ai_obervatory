#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ ! -e images.tar ]]
docker build -t observatory-local:0.2 -f Dockerfile ..
docker pull postgres:17-bookworm
docker pull nginx:stable-alpine
docker save -o images.tar observatory-local:0.2 postgres:17-bookworm nginx:stable-alpine
sha256sum images.tar
