#!/bin/sh
# Runs every built test binary. Each test is its own main() and returns
# non-zero on failure. No framework, on purpose.

fail=0
ran=0
for t in "$@"; do
    [ -x "$t" ] || continue
    ran=$((ran + 1))
    name=$(basename "$t")
    if out=$("$t" 2>&1); then
        if [ -n "$out" ]; then printf '%s: %s\n' "$name" "$out"; fi
        printf 'ok   %s\n' "$name"
    else
        printf 'FAIL %s\n' "$name"
        [ -n "$out" ] && printf '%s\n' "$out" | sed 's/^/     /'
        fail=$((fail + 1))
    fi
done
if [ "$ran" -eq 0 ]; then
    echo "no tests built"
    exit 1
fi
printf '%d test(s), %d failure(s)\n' "$ran" "$fail"
[ "$fail" -eq 0 ]
