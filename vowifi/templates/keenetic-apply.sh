real_apply "$@"
root_only
for utility in timeout env awk grep cmp cksum ip iptables; do need "$utility"; done
[ -x "$NDMC" ] || fail "NDMS CLI unavailable: $NDMC"
[ -x "$XKEEN" ] || fail "Xkeen launcher unavailable: $XKEEN"
[ -f "$XKEEN_EXCLUDE" ] && [ ! -L "$XKEEN_EXCLUDE" ] || fail 'Expected a regular existing Xkeen exclusion file'
[ ! -e "$XKEEN_EXCLUDE.vowifi-tmp-$PLAN_ID" ] || fail 'An earlier temporary exclusion file requires review'
ip link show "$WAN_DEVICE" >/dev/null 2>&1 || fail 'WAN device does not exist'
take_lock
trap 'release_lock' 0
trap 'exit 130' 2
trap 'exit 143' 15
if [ -f "$STATE/status" ] && [ "$(cat "$STATE/status")" = complete ]; then
    sh "$PLAN_DIR/verify.sh" --apply
    printf 'Already installed and verified; no restart.\n'
    exit 0
fi
archive_completed_rollback
[ ! -e "$STATE" ] || fail 'Plan state already exists; inspect or roll back it before retrying'
mkdir "$STATE"
chmod 700 "$STATE"
printf 'preflight\n' >"$STATE/status"
capture_ndms_config "$STATE/running-config.before.private"
cp -p "$XKEEN_EXCLUDE" "$STATE/ip_exclude.before"
: >"$STATE/route.intents"
: >"$STATE/exclusion.additions"

# Check ALL requested routes before changing any route or proxy setting.
for address in $ADDRESSES; do
    if [ -n "$(route_lines "$STATE/running-config.before.private" "$address")" ]; then
        ndms_expected_route "$STATE/running-config.before.private" "$address" || fail "Conflicting route to $address; inspect it manually"
    fi
    if ! awk -v ip="$address" '$0==ip || $0==ip"/32" {found=1} END {exit !found}' "$XKEEN_EXCLUDE"; then
        printf '%s/32\n' "$address" >>"$STATE/exclusion.additions"
    fi
done
printf 'applying\n' >"$STATE/status"
ROLLBACK_NEEDED=1
on_exit() {
    apply_status=$?
    trap - 0 2 15
    release_lock
    if [ "$apply_status" != 0 ] && [ "$ROLLBACK_NEEDED" = 1 ]; then
        printf 'Apply failed; rolling back only recorded additions.\n' >&2
        if ! sh "$PLAN_DIR/rollback.sh" --apply; then
            printf 'Automatic rollback needs attention; private state: %s\n' "$STATE" >&2
        fi
    fi
    exit "$apply_status"
}
trap on_exit 0
for address in $ADDRESSES; do
    if [ -z "$(route_lines "$STATE/running-config.before.private" "$address")" ]; then
        # Record intent before the command so interruption cannot orphan an addition.
        printf '%s\n' "$address" >>"$STATE/route.intents"
        ndm "ip route $address $GATEWAY $NDMS_INTERFACE !$TAG" >"$STATE/last-command.private"
    fi
done
if [ -s "$STATE/route.intents" ]; then
    ndm 'system configuration save' >"$STATE/last-command.private"
fi
if [ -s "$STATE/exclusion.additions" ]; then
    {
        printf '# BEGIN %s\n' "$TAG"
        cat "$STATE/exclusion.additions"
        printf '# END %s\n' "$TAG"
    } >"$STATE/exclusion.block"
    cp -p "$XKEEN_EXCLUDE" "$XKEEN_EXCLUDE.vowifi-tmp-$PLAN_ID"
    # A separator also handles an original file without a final newline.
    printf '\n' >>"$XKEEN_EXCLUDE.vowifi-tmp-$PLAN_ID"
    cat "$STATE/exclusion.block" >>"$XKEEN_EXCLUDE.vowifi-tmp-$PLAN_ID"
    mv "$XKEEN_EXCLUDE.vowifi-tmp-$PLAN_ID" "$XKEEN_EXCLUDE"
    signature "$XKEEN_EXCLUDE" >"$STATE/exclusion.after.cksum"
    printf 'yes\n' >"$STATE/proxy.changed"
fi
restart_needed=0
[ ! -f "$STATE/proxy.changed" ] || restart_needed=1
for address in $ADDRESSES; do xkeen_runtime_has "$address" || restart_needed=1; done
if [ "$restart_needed" = 1 ]; then
    printf 'Restarting Xkeen; existing proxy connections can reconnect.\n'
    "$XKEEN" -restart >"$STATE/xkeen-restart.private" 2>&1
fi
sh "$PLAN_DIR/verify.sh" --apply
printf 'complete\n' >"$STATE/status"
ROLLBACK_NEEDED=0
printf 'Applied. Private backup/state: %s\n' "$STATE"
