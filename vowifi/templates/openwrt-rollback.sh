real_apply "$@"
root_only
need uci
[ -f "$STATE/status" ] || fail 'No state for this plan'
[ "$(cat "$STATE/status")" != rolled-back ] || { printf 'Already rolled back.\n'; exit 0; }
SECTION="vowifi_$PLAN_ID"
take_lock
trap 'release_lock' 0
finish_preflight_rollback
if [ "$(cat "$STATE/status")" = applying ] && [ ! -f "$STATE/pbr.committed" ]; then
    # Preflight guaranteed no foreign pending pbr changes at the start.
    # Refuse pending edits outside our own section instead of discarding them.
    uci changes pbr | awk -v section="pbr.$SECTION" 'index($0,section)!=1 && $0!="" {bad=1} END{exit bad}' || fail 'Uncommitted foreign pbr edits appeared; merge manually'
    uci -q revert "pbr.$SECTION" || :
fi
[ -z "$(uci changes pbr)" ] || fail 'Pending pbr changes require review before rollback'
if uci -q get "pbr.$SECTION" >/dev/null; then
    # A failed service restart is a reason TO roll back, not a reason to block it.
    # Ownership is checked separately from runtime service health.
    openwrt_policy_matches || fail 'Policy changed after installation; merge manually'
    uci delete "pbr.$SECTION"
    uci commit pbr
    "$PBR_SERVICE" restart >"$STATE/pbr-rollback.private" 2>&1
fi
printf 'rolled-back\n' >"$STATE/status"
printf 'Removed only the policy section created by this plan.\n'
