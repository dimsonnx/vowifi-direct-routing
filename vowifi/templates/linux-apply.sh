real_apply "$@"
root_only
need ip; need awk
ip link show "$WAN_DEVICE" >/dev/null 2>&1 || fail 'Unknown WAN device'
take_lock
trap 'release_lock' 0
trap 'exit 130' 2
trap 'exit 143' 15
if [ -f "$STATE/status" ] && [ "$(cat "$STATE/status")" = complete ]; then
    sh "$PLAN_DIR/verify.sh" --apply
    printf 'Already installed.\n'; exit 0
fi
archive_completed_rollback
[ ! -e "$STATE" ] || fail 'Existing state requires rollback/review'
# A dedicated priority/protocol makes ownership explicit and conflicts visible.
ip -4 rule show | awk -v priority="$RULE_PRIORITY:" '$1==priority {found=1} END{exit found}' || fail 'Requested rule priority is occupied'
[ -z "$(ip -4 route show table all proto "$ROUTE_PROTOCOL")" ] || fail 'Requested local route protocol number is occupied'
for address in $ADDRESSES; do
    [ -z "$(ip -4 route show table main exact "$address/32")" ] || fail "Existing host route to $address; inspect/adapt manually"
done
for chain in $TPROXY_CHAINS; do need iptables; iptables -t mangle -S "$chain" >/dev/null || fail "Missing dedicated proxy chain: $chain"; done
mkdir "$STATE"; chmod 700 "$STATE"
printf 'preflight\n' >"$STATE/status"
: >"$STATE/route.intents"; : >"$STATE/rule.intents"; : >"$STATE/firewall.intents"
printf 'applying\n' >"$STATE/status"
on_exit() {
    apply_status=$?; trap - 0 2 15; release_lock
    if [ "$apply_status" != 0 ]; then
        if ! sh "$PLAN_DIR/rollback.sh" --apply; then printf 'Rollback needs review: %s\n' "$STATE" >&2; fi
    fi
    exit "$apply_status"
}
trap on_exit 0
for address in $ADDRESSES; do
    printf '%s\n' "$address" >>"$STATE/route.intents"
    ip -4 route add "$address/32" via "$GATEWAY" dev "$WAN_DEVICE" proto "$ROUTE_PROTOCOL"
    printf '%s\n' "$address" >>"$STATE/rule.intents"
    ip -4 rule add priority "$RULE_PRIORITY" to "$address/32" lookup main
    for chain in $TPROXY_CHAINS; do
        printf '%s %s\n' "$chain" "$address" >>"$STATE/firewall.intents"
        iptables -t mangle -I "$chain" 1 -d "$address/32" -m comment --comment "$TAG" -j RETURN
    done
done
sh "$PLAN_DIR/verify.sh" --apply
printf 'complete\n' >"$STATE/status"
trap 'release_lock' 0
printf 'Runtime rules applied. Use the documented systemd unit to reapply at boot.\n'
