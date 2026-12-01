#!/bin/sh
# Start Authelia zodra het dashboard een configuratie heeft geschreven, en herstart Authelia
# wanneer het dashboard /config/.restart wijzigt. Zo heeft het dashboard geen Docker-socket nodig.
CFG=/config/configuration.yml
token() { cat /config/.restart 2>/dev/null || echo none; }
pid=""
trap 'if [ -n "$pid" ]; then kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; fi; exit 0' TERM INT

echo "[run] wachten op configuratie van het dashboard..."
while :; do
  if [ ! -s "$CFG" ]; then
    sleep 3 & wait $!
    continue
  fi
  last=$(token)
  echo "[run] Authelia starten"
  authelia --config "$CFG" &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    sleep 2 & wait $!
    if [ "$(token)" != "$last" ] || [ ! -s "$CFG" ]; then
      echo "[run] configuratie gewijzigd, Authelia herstarten"
      kill "$pid" 2>/dev/null
      wait "$pid" 2>/dev/null
      break
    fi
  done
  pid=""
  sleep 3 & wait $!
done
