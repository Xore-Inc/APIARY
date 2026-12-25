# token-edge (#4861)

DNS tokens have names like `<token>.t.DOMAIN` that point at the VPS itself, not at Cloudflare.
This listener answers them over HTTP and HTTPS and passes the request, with the visitor's address,
to the token router on the homeserver. Any other name gets no certificate and no answer.

| Visitor | Way |
|---|---|
| IPv4, from Cloudflare | Traefik, as before |
| IPv4, from anywhere else | `vps/cloudflare-origin-guard.sh` redirects 80 and 443 to 18480 and 18443 here |
| IPv6 | 80 and 443 here directly |

One source (an IPv4 address or an IPv6 /64) gets 8 connections at once and 60 new ones, then one per
second; an IPv6 /48 as a whole gets 8 times that; all together 1024. More are closed, and the log says once a minute how many. From outside,
18480 and 18443 take only connections the guard has redirected.

## Switching it on

1. Certificate: `TOKEN_TLS_ZONE` on the homeserver, see
   [`ops/lan-access/README.md`](../../../ops/lan-access/README.md). It fills
   `/root/vps/secrets/token-edge/` on the VPS.
2. `ops/swarm/stackctl.py ensure token-edge`.
3. On the VPS: `vps/install-cloudflare-origin-guard.sh`, then the two IPv6 rules, at runtime and
   permanently, without a reload:

   ```bash
   for port in 80 443; do
     rule="rule family=\"ipv6\" port port=\"$port\" protocol=\"tcp\" accept"
     firewall-cmd --zone=public --add-rich-rule="$rule"
     firewall-cmd --permanent --zone=public --add-rich-rule="$rule"
   done
   ```

## Rollback

On the VPS, `iptables -w -t nat -D PREROUTING -j APIARY-CF-DIRECT` takes the redirect away at once;
Traefik stays Cloudflare-only because the filter chain is a separate one. The timer that
refreshes the list would set the jump again, so install the previous guard script too. Don't use the guard's own
`rollback` here: it removes the filter chain as well. Remove the IPv6 rules with
`--remove-rich-rule`. The previous image digest:
[`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md), "Rollback".
