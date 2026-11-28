real_apply "$@"
root_only
need uci
[ -x "$PBR_SERVICE" ] || fail 'Install/configure the OpenWrt pbr service first; see docs/platforms/openwrt.md'
[ "$(uci -q get pbr.config.enabled)" = 1 ] || fail 'pbr must already be enabled; this tool does not change global service policy'
[ "$(uci -q get "network.$WAN_INTERFACE")" = interface ] || fail 'Unknown logical WAN interface'
[ -z "$(uci changes pbr)" ] || fail 'Commit or revert pending pbr edits before installation'
SECTION="vowifi_$PLAN_ID"
take_lock
trap 'release_lock' 0
trap 'exit 130' 2
trap 'exit 143' 15
if [ -f "$STATE/status" ] && [ "$(cat "$STATE/status")" = complete ]; then
    sh "$PLAN_DIR/verify.sh" --apply
    printf 'Already installed; no pbr restart.\n'; exit 0
fi
archive_completed_rollback
[ ! -e "$STATE" ] || fail 'Existing state requires review/rollback'
if uci -q get "pbr.$SECTION" >/dev/null; then fail 'Section name collision; existing configuration is untouched'; fi
mkdir "$STATE"; chmod 700 "$STATE"
printf 'preflight\n' >"$STATE/status"
uci export pbr >"$STATE/pbr.before.private"
printf 'applying\n' >"$STATE/status"
on_exit() {
    apply_status=$?
    trap - 0 2 15
    release_lock
    if [ "$apply_status" != 0 ]; then
        # Rollback is allowed to revert this tool's unfinished UCI transaction.
        if ! sh "$PLAN_DIR/rollback.sh" --apply; then printf 'Rollback needs review: %s\n' "$STATE" >&2; fi
    fi
    exit "$apply_status"
}
trap on_exit 0
printf 'yes\n' >"$STATE/section.intent"
uci set "pbr.$SECTION=policy"
uci set "pbr.$SECTION.name=$TAG"
uci set "pbr.$SECTION.interface=$WAN_INTERFACE"
uci set "pbr.$SECTION.dest_addr=$CIDRS"
uci set "pbr.$SECTION.enabled=1"
uci reorder "pbr.$SECTION=0"
uci commit pbr
printf 'yes\n' >"$STATE/pbr.committed"
"$PBR_SERVICE" restart >"$STATE/pbr-restart.private" 2>&1
sh "$PLAN_DIR/verify.sh" --apply
printf 'complete\n' >"$STATE/status"
trap 'release_lock' 0
printf 'Applied pbr destination policy. Configure any separate TPROXY bypass in its owning application.\n'
