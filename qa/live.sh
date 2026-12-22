#!/bin/bash
# Usage: live.sh <binary> <port> [strict]. Never prints the proxy secret.
set -u
umask 077
secret="$RUNNER_TEMP/$1.secret"; log="$RUNNER_TEMP/$1.log"
# The soft limit macOS gives an application started from Finder.
ulimit -S -n 256
"./$1" --port "$2" --secret-file "$secret" > "$log" 2>&1 & proxy=$!
trap 'kill "$proxy" 2>/dev/null' EXIT
for _ in {1..50}; do [ -s "$secret" ] && break; sleep .1; done
sleep 1
grep 'open files' "/proc/$proxy/limits"

dcs="1 2 -2 3 4 -4 5 203"
probe() {
  node scripts/probe_proxy.mjs --port "$1" --secret-file "$secret" --dc "$2" --batched --timeout-ms 20000 \
    > "$RUNNER_TEMP/$1.$2.$3" 2>&1
}
failed=0
report() {
  if [ "$2" = 0 ]; then echo "  ok    $1"; else echo "  FAIL  $1"; failed=$((failed + 1)); fi
}

echo "All data centres at once, twice:"
for round in 1 2; do
  pids=(); names=()
  for dc in $dcs; do probe "$2" "$dc" "$round" & pids+=($!); names+=("$dc"); done
  for index in "${!pids[@]}"; do
    wait "${pids[$index]}"; report "round $round DC ${names[$index]}" $?
  done
done

echo "HTTPS through SOCKS5:"
for scheme in socks5h socks5; do
  code=$(curl -sS -o /dev/null -m 20 -x "$scheme://127.0.0.1:$2" -w '%{http_code}' https://t.me/ 2>"$RUNNER_TEMP/curl")
  [[ "$code" =~ ^[23] ]]; report "https://t.me/ by $([ $scheme = socks5 ] && echo address || echo name): $code $(cat "$RUNNER_TEMP/curl")" $?
done
kill -0 "$proxy"; report "the proxy is still running" $?
echo "Log:"; grep -v 'tg://' "$log" | tail -12
echo "failed: $failed"
[ "${3:-}" != strict ] || [ "$failed" = 0 ]
