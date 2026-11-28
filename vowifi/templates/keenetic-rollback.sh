real_apply "$@"
root_only
[ -f "$STATE/status" ] || fail 'No state for this plan; no router changes made'
[ "$(cat "$STATE/status")" != rolled-back ] || { printf 'Already rolled back.\n'; exit 0; }
take_lock
trap 'release_lock' 0
trap 'exit 130' 2
trap 'exit 143' 15
finish_preflight_rollback
check_exclusion_block
capture_ndms_config "$STATE/running-config.rollback.private"

# Refuse changed owned routes before doing any rollback mutations.
if [ -f "$STATE/route.intents" ]; then
    while IFS= read -r address; do
        row=$(route_lines "$STATE/running-config.rollback.private" "$address")
        [ -n "$row" ] || continue
        if ! printf '%s\n' "$row" | awk -v marker="!$TAG" '$NF==marker {owned=1} END{exit !owned}'; then
            fail "Route $address is no longer tool-owned; merge manually"
        fi
        ndms_expected_route "$STATE/running-config.rollback.private" "$address" || fail "Owned route $address was edited"
    done <"$STATE/route.intents"
fi
remove_exclusion_block
if [ -f "$STATE/route.intents" ]; then
    while IFS= read -r address; do
        row=$(route_lines "$STATE/running-config.rollback.private" "$address")
        [ -n "$row" ] || continue
        ndm "no ip route $address $NDMS_INTERFACE" >"$STATE/last-command.private"
    done <"$STATE/route.intents"
    if [ -s "$STATE/route.intents" ]; then ndm 'system configuration save' >"$STATE/last-command.private"; fi
fi
if [ -f "$STATE/proxy.changed" ]; then "$XKEEN" -restart >"$STATE/xkeen-rollback.private" 2>&1; fi
printf 'rolled-back\n' >"$STATE/status"
printf 'Rolled back this plan. Pre-existing routes and unrelated exclusions were preserved.\n'
