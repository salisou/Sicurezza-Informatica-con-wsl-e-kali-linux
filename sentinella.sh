#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$SCRIPT_DIR"

if ! command -v python3 >/dev/null 2>&1; then
    printf '%s\n' "Errore: Python 3 non è installato o non è disponibile nel PATH." >&2
    exit 1
fi

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
    printf '%s\n' "Errore: Sentinella richiede Python 3.10 o successivo." >&2
    exit 1
fi

PORTRAIT="$SCRIPT_DIR/src/sentinella/portrait_matrix.ans"
if [ -t 1 ] && [ -t 2 ] && [ -r "$PORTRAIT" ] && [ "${NO_COLOR+x}" != x ]; then
    cat "$PORTRAIT" >&2
fi

exec python3 -m src.sentinella "$@"
