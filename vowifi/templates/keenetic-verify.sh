real_apply "$@"
root_only
need timeout; need awk; need ip; need iptables
verify_cfg=$(mktemp)
trap 'rm -f "$verify_cfg"' 0
capture_ndms_config "$verify_cfg"
for address in $ADDRESSES; do
    ndms_expected_route "$verify_cfg" "$address" || fail "Saved CLI route not as planned: $address"
    awk -v ip="$address" '$0==ip || $0==ip"/32" {found=1} END {exit !found}' "$XKEEN_EXCLUDE" || fail "Missing Xkeen exclusion: $address"
    xkeen_runtime_has "$address" || fail "Runtime Xkeen exclusion not detected: $address (inspect chain/ipset mode)"
    ip route get "$address" | awk -v dev="$WAN_DEVICE" '
      {for(i=1;i<NF;i++) if($i=="dev" && $(i+1)==dev) found=1} END{exit !found}' || fail "Unmarked kernel route does not use $WAN_DEVICE: $address"
done
printf 'Configuration/runtime route checks passed. A real phone call still verifies VoWiFi.\n'
