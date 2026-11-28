# Shared by generated apply.sh/rollback.sh/verify.sh. POSIX sh, BusyBox compatible.
# plan.conf is generated locally from validated values, not fetched by the router.
set -eu
umask 077
PLAN_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
. "$PLAN_DIR/plan.conf"
STATE="$STATE_ROOT/$PLAN_ID"
TAG="VoWiFi_v1_$PLAN_ID"

fail() { printf '%s\n' "ERROR: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "Required command missing: $1"; }
root_only() { [ "$(id -u)" = 0 ] || fail 'Run the router script as root'; }
signature() { cksum "$1" | awk '{print $1 " " $2}'; }

real_apply() {
    case "${1-}" in
        --apply) [ "$#" = 1 ] || fail 'Unexpected arguments' ;;
        '') cat "$PLAN_DIR/PLAN.txt"; printf '\nPreview only. Run with --apply to change the router.\n'; exit 0 ;;
        *) fail 'Usage: sh apply.sh [--apply] (also rollback.sh / verify.sh)' ;;
    esac
}

# A mkdir lock serializes this tool's operations, including different plan IDs.
# It does not pretend to lock other router-management applications.
take_lock() {
    [ ! -L "$STATE_ROOT" ] || fail 'State root must not be a symlink'
    mkdir -p "$STATE_ROOT"
    [ -d "$STATE_ROOT" ] && [ -O "$STATE_ROOT" ] || fail 'State root must belong to the executing administrator'
    chmod 700 "$STATE_ROOT"
    mkdir "$STATE_ROOT/install.lock" 2>/dev/null || fail "Busy: $STATE_ROOT/install.lock"
    LOCK_HELD=1
}
archive_completed_rollback() {
    if [ -f "$STATE/status" ] && [ "$(cat "$STATE/status")" = rolled-back ]; then
        prior_state="$STATE.previous.$$"
        [ ! -e "$prior_state" ] || fail 'Prior state archive name is occupied'
        mv "$STATE" "$prior_state"
    fi
}
finish_preflight_rollback() {
    if [ "$(cat "$STATE/status")" = preflight ]; then
        printf 'rolled-back\n' >"$STATE/status"
        printf 'Only preflight ran; there were no network changes to undo.\n'
        exit 0
    fi
}
release_lock() {
    if [ "${LOCK_HELD-0}" = 1 ]; then rmdir "$STATE_ROOT/install.lock"; LOCK_HELD=0; fi
}

ndm() {
    # Native NDMS binaries must not accidentally load Entware libraries.
    timeout 20 env LD_LIBRARY_PATH= "$NDMC" -c "$1"
}
capture_ndms_config() {
    ndm 'show running-config' >"$1"
    # Fail closed on JSON/errors/empty output: this adapter needs native CLI text.
    grep -Eq '^(!|system |interface |ip )' "$1" || fail 'Unrecognized NDMS config format; use the documented manual/import method'
}
route_lines() {
    awk -v target="$2" '$1=="ip" && $2=="route" && ($3==target || $3==target"/32") {print}' "$1"
}
ndms_expected_route() {
    awk -v target="$2" -v gateway="$GATEWAY" -v iface="$NDMS_INTERFACE" '
      $1=="ip" && $2=="route" && ($3==target || $3==target"/32") {
        count++; if ($4==gateway && $5==iface) correct++
      }
      END {exit !(count==1 && correct==1)}' "$1"
}
xkeen_runtime_has() {
    xr_ip=$1
    for xr_chain in xkeen xkeen_mask; do
        xr_rules=$(iptables -t mangle -S "$xr_chain" 2>/dev/null) || return 1
        if printf '%s\n' "$xr_rules" | grep -F -- "-d $xr_ip/32 -j RETURN" >/dev/null; then
            :
        elif printf '%s\n' "$xr_rules" | grep -F -- '--match-set user_exclude dst' | grep -F -- '-j RETURN' >/dev/null; then
            command -v ipset >/dev/null 2>&1 || return 1
            ipset test user_exclude "$xr_ip" >/dev/null 2>&1 || return 1
        else
            return 1
        fi
    done
}

# Rollback refuses to overwrite edits inside the tool's own exclusion block.
# Unrelated lines added since installation are preserved.
check_exclusion_block() {
    [ -s "$STATE/exclusion.block" ] || return 0
    [ -f "$XKEEN_EXCLUDE" ] || fail 'Exclusion file disappeared; inspect the private backup'
    awk -v begin="# BEGIN $TAG" -v end="# END $TAG" '
      $0==begin {inside=1} inside {print} $0==end {inside=0}' "$XKEEN_EXCLUDE" >"$STATE/block.current"
    if [ -s "$STATE/block.current" ]; then
        cmp -s "$STATE/exclusion.block" "$STATE/block.current" || fail 'Managed block was edited; merge it manually before rollback'
    fi
}
remove_exclusion_block() {
    [ -s "$STATE/exclusion.block" ] || return 0
    [ -s "$STATE/block.current" ] || return 0
    if [ "$(signature "$XKEEN_EXCLUDE")" = "$(cat "$STATE/exclusion.after.cksum")" ]; then
        cp -p "$STATE/ip_exclude.before" "$XKEEN_EXCLUDE"
    else
        cp -p "$XKEEN_EXCLUDE" "$STATE/exclusion.rollback.tmp"
        awk -v begin="# BEGIN $TAG" -v end="# END $TAG" '
          $0==begin {inside=1; next} $0==end {inside=0; next} !inside {print}' "$XKEEN_EXCLUDE" >"$STATE/exclusion.rollback.tmp"
        # State and config can be on different filesystems: stage beside the target.
        cp -p "$STATE/exclusion.rollback.tmp" "$XKEEN_EXCLUDE.vowifi-tmp-$PLAN_ID"
        mv "$XKEEN_EXCLUDE.vowifi-tmp-$PLAN_ID" "$XKEEN_EXCLUDE"
    fi
}

linux_route_matches() {
    ip -N -4 route show table main exact "$1/32" | awk -v address="$1" -v gateway="$GATEWAY" -v dev="$WAN_DEVICE" -v proto="$ROUTE_PROTOCOL" '
      ($1==address || $1==address"/32") {
        for(i=1;i<NF;i++) {
          if($i=="via" && $(i+1)==gateway) g=1
          if($i=="dev" && $(i+1)==dev) d=1
          if($i=="proto" && $(i+1)==proto) p=1
        }
      } END {exit !(g && d && p)}'
}
linux_rule_matches() {
    ip -4 rule show | awk -v address="$1" -v priority="$RULE_PRIORITY:" '
      $1==priority {
        a=0; t=0
        for(i=1;i<NF;i++) {
          if($i=="to" && ($(i+1)==address || $(i+1)==address"/32")) a=1
          if($i=="lookup" && ($(i+1)=="main" || $(i+1)=="254")) t=1
        }
        if(a && t) found=1
      } END {exit !found}'
}

openwrt_policy_matches() {
    ow_section="vowifi_$PLAN_ID"
    [ "$(uci -q get "pbr.$ow_section")" = policy ] &&
    [ "$(uci -q get "pbr.$ow_section.name")" = "$TAG" ] &&
    [ "$(uci -q get "pbr.$ow_section.interface")" = "$WAN_INTERFACE" ] &&
    [ "$(uci -q get "pbr.$ow_section.dest_addr")" = "$CIDRS" ] &&
    [ "$(uci -q get "pbr.$ow_section.enabled")" = 1 ]
}
