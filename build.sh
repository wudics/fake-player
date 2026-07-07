#!/bin/bash
set -e

STEAM_RUNTIME="${HOME}/.local/share/Steam/steamrt64"

if [ ! -f "${STEAM_RUNTIME}/libsteam_api.so" ]; then
    echo "Error: libsteam_api.so not found at ${STEAM_RUNTIME}"
    exit 1
fi

export CGO_CFLAGS="-I${STEAM_RUNTIME}/include"
export CGO_LDFLAGS="-L${STEAM_RUNTIME} -lsteam_api -Wl,-rpath,${STEAM_RUNTIME}"
export GOTOOLCHAIN=local

exec /tmp/go/bin/go build -o fake-player ./cmd/fake-player
