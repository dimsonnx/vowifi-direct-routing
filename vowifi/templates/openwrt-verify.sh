real_apply "$@"
root_only
need uci
openwrt_policy_matches || fail 'Owned pbr policy is missing or changed'
"$PBR_SERVICE" status
printf 'pbr configuration checks passed. Verify LAN traffic and any separate transparent-proxy exclusion.\n'
