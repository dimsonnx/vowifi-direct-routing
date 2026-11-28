real_apply "$@"
root_only
[ -f "$STATE/status" ] || fail 'No runtime state for this plan'
[ "$(cat "$STATE/status")" != rolled-back ] || { printf 'Already rolled back.\n'; exit 0; }
take_lock
trap 'release_lock' 0
finish_preflight_rollback
# Validate ownership before removing any part of the plan.
while IFS= read -r address; do
    if [ -n "$(ip -4 route show table main exact "$address/32")" ]; then
        linux_route_matches "$address" || fail "Route $address was changed; merge manually"
    fi
done <"$STATE/route.intents"
while read -r chain address; do
    if iptables -t mangle -C "$chain" -d "$address/32" -m comment --comment "$TAG" -j RETURN 2>/dev/null; then
        iptables -t mangle -D "$chain" -d "$address/32" -m comment --comment "$TAG" -j RETURN
    fi
done <"$STATE/firewall.intents"
while IFS= read -r address; do
    if linux_rule_matches "$address"; then ip -4 rule del priority "$RULE_PRIORITY" to "$address/32" lookup main; fi
done <"$STATE/rule.intents"
while IFS= read -r address; do
    if linux_route_matches "$address"; then ip -4 route del "$address/32" via "$GATEWAY" dev "$WAN_DEVICE" proto "$ROUTE_PROTOCOL"; fi
done <"$STATE/route.intents"
printf 'rolled-back\n' >"$STATE/status"
printf 'Removed only recorded routes, destination rules, and tagged proxy exemptions.\n'
