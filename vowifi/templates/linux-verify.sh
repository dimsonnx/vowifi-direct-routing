real_apply "$@"
root_only
for address in $ADDRESSES; do
    linux_route_matches "$address" || fail "Owned WAN route missing/changed: $address"
    linux_rule_matches "$address" || fail "Destination rule missing: $address"
    for chain in $TPROXY_CHAINS; do
        iptables -t mangle -C "$chain" -d "$address/32" -m comment --comment "$TAG" -j RETURN || fail 'Proxy bypass rule missing'
    done
done
printf 'Runtime configuration checks passed. Check rule priority and actual LAN/WAN captures.\n'
