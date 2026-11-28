# DNS detection pack - rev 4 (tunnel + anomaly + VPN on port 53)

Suricata 6.0 and 7.0, Lua rules only. Detection only: nothing is extracted or stored.
DDNS rules (1000301-1000307) are separate and are not touched by this pack.

Tested on Suricata 7.0.3 and 6.0.4 against a 3,859-packet test capture with 136 hosts
(normal clients, three tunnels, every crafted / malformed / spoofed / large / recon case, 20 VPN /
proxy cases on UDP and TCP 53, spoofed 0.0.0.0/8 sources, and look-alike negatives). Every host raised
exactly the expected rules and nothing else, with one worker thread and with 4 and 8 workers using
`autofp-scheduler: ippair` (see "Threads").

## What's new in rev 4

- **Port 53 only, every rule.** The tunnel rules used to match DNS that Suricata parsed on any port.
  Now queries match `-> any 53` and answers match `any 53 -> any`.
  The anomaly, VPN and spoof rules were already on port 53 only. They are written as `-> any 53`, `any 53 ->`, or `<> any 53`.
  Tested with Suricata also parsing DNS on port 5300: a tunnel, a WireGuard handshake, a crafted query,
  a 0.0.0.0/8 query and OpenVPN-TCP on 5300 all stay silent. The rev 3 tunnel rules raised 8 alerts there.
- **DNS on other ports is tagged, never alerted** (new file local-dns-offport.rules). The same tunnel and
  anomaly engines run on DNS that Suricata parses on any other port (5300, ...). Instead of alerting, they
  set `dnsoff_*` flowbits, which show up in the eve DNS and flow events.
- **VPN on UDP 53**: new IKE/IPsec (1000458) and L2TP (1000459) rules, raw IPv6 in 1000456. Also:
  - a raw IPv4 packet now needs a valid IP header checksum
  - **1000460 CONFIRMED** fires when the server answers the handshake in the same protocol
  - per-protocol rules alert once per client
  - unknown protocols need 3 non-DNS packets
- **VPN on TCP 53**: a new small engine (1000477, dns_vpn_tcp.lua) covers OpenVPN-TCP (1000478), PPTP (1000479),
  SOCKS4/5 (1000480) and encrypted streams such as Shadowsocks / VMess (1000481). Also:
  - **1000482 CONFIRMED** fires when the server answers in the same protocol
  - new HTTP CONNECT (1000483) and WebSocket tunnel (1000484) rules
  - 1000473 now uses the engine's verdict
- **Spoofed source 0.0.0.0/8** (IPv4 only), UDP and TCP: 1000424-1000427, header-only rules, no Lua.

## Files

| File | Goes to | Purpose |
|---|---|---|
| local-dns-tunnel.rules | rule dir | 1000101-1000106 content rules (rev 3) |
| local-dns-tunnel-lua.rules | rule dir | 1000200-1000206 Lua tunnel rules (rev 3) |
| local-dns-anomaly.rules | rule dir | 1000400-1000484 crafted / malformed / spoof / large / recon / VPN (rev 2) |
| local-dns-offport.rules | rule dir | 1000500-1000521 DNS on ports other than 53: tags only, no alerts (new, optional) |
| dns_tunnel_context.lua | default-rule-path | context + confidence engine (rule 1000200) |
| dns_tunnel_score.lua, dns_tunnel_unique.lua, dns_tunnel_response.lua | default-rule-path | unchanged |
| dns_anomaly.lua | default-rule-path | wire-level UDP DNS + VPN engine (rule 1000400, rev 2) |
| dns_vpn_tcp.lua | default-rule-path | TCP 53 VPN / proxy engine (rule 1000477, new) |
| dns-tunnel-allowlist.txt | /etc/suricata/ | unchanged |

**dns_tunnel_allow.lua is no longer used**: rev 3 rules read the engine's `dnst_ok` verdict instead.
Remove it from the rule dir.

## Install

```yaml
# suricata.yaml
default-rule-path: /var/lib/suricata/rules      # .lua files go here
rule-files:
  - local-dns-tunnel.rules
  - local-dns-tunnel-lua.rules
  - local-dns-anomaly.rules
  - local-dns-offport.rules      # optional: tag DNS seen on other ports
app-layer:           # only needed for local-dns-offport.rules: the extra ports to parse as DNS
  protocols:
    dns:
      tcp:
        detection-ports:
          dp: 53, 5300
      udp:
        detection-ports:
          dp: 53, 5300
security:            # Suricata 7.0.3 and later only (6.x has no such key)
  lua:
    allow-rules: true
outputs:
  - eve-log:
      types:
        - alert:
            metadata: yes    # default; puts flowints / flowvars (the verdicts) in the alert
```

```
suricata -T -c /etc/suricata/suricata.yaml      # must load all three files without errors
```

Keep engine rules **1000200**, **1000400** and **1000477** enabled. They never alert, but every other Lua rule
reads their verdicts. If you disable them, the reader rules stop matching without any error.

## Multi-org / many business units

- Every rule inspects port 53 only (client -> 53, or 53 -> client). Traffic on other ports is never inspected,
  even when Suricata parses it as DNS.
- No address groups and no `$HOME_NET`. Every rule is `any any`. Client and server roles come from
  port 53 and flow direction, so the rules work the same for every org's IP ranges and resolvers.
- State is kept per client IP + domain (tunnel) or per client / server IP (anomaly), so one noisy
  business unit does not raise or hide alerts for another.
- A domain becomes "multi-client" when 10 or more clients send unique names under it, and stays that way for 24 h.
  Typical causes are vendor telemetry, CDN or AV hash lookups. Tunnel rules are muted for that domain,
  and 1000206 alerts once instead, so a mass infection is still visible.
- Where the source IP is the same for many orgs (NAT, resolvers forwarding to resolvers), the alert
  still has the client and resolver in `dnst_client` / `dnst_resolver` and in `src_ip` / `dest_ip`.

## Tunnel rules (rev 3) - what changed for accuracy

1000200 now scores the **client + domain pair** over 10 minutes and writes these values for every query:

| Value | Meaning |
|---|---|
| dnst_ok | 1 = this query may alert. 0 when the name is allowlisted, was already seen (repeat), the client keeps repeating names (telemetry), or the domain is multi-client |
| dnst_conf | confidence 0-100 for the pair |
| dnst_why | the reasons, e.g. `new_names=100% avg_len=171 enc=base32(100%) entropy=4.9 tunnel_types=TXT rate=43/min` |
| dnst_hi_new / dnst_med_new | first time the pair reaches high / medium |
| dnst_flood_new | first time the domain becomes multi-client |
| dnst_client, dnst_resolver, dnst_domain, dnst_samples, dnst_encoding, dnst_tool_hint, dnst_queries, dnst_unique, dnst_bytes, dnst_per_min | alert context |

Confidence points (no points until the pair has 15 queries):

| Sign | Points |
|---|---|
| share of new names >= 90% (>= 75%) | +25 (+15) |
| average data length >= 50 (>= 30, >= 20) | +25 (+15, +5) |
| one encoding (base32 / base64 / hex / binary) in >= 80% of names | +15 |
| entropy >= 4.2 (>= 3.7) | +15 (+8) |
| TXT / NULL / CNAME / MX / ANY in >= 50% of queries | +10 |
| >= 30 queries per minute | +10 |
| >= 100 names | +10 |
| names look like dictionary words (no encoding, low entropy) | capped at 30 |
| many clients on the domain | -30 |

High is 70 or more, medium is 45-69.

| SID | Rule | Change |
|---|---|---|
| 1000101-1000106 | content rules | gated by `dnst_ok`, `any` instead of `$HOME_NET` |
| 1000201, 1000203 | Lua score / answers | gated by `dnst_ok` |
| 1000202 | unique subdomains / volume | gated by `dnst_ok` and confidence >= 40. Subdomain brute force now goes to the recon rules instead |
| **1000204** | HIGH confidence tunnel | new, priority 1, one per client + domain per 10 min |
| **1000205** | MEDIUM confidence tunnel | new, priority 2 (catches slow / low-volume tunnels) |
| **1000206** | many clients, many unique names under one domain | new (mass infection / random-subdomain attack) |

Test results: the dnstt-like tunnel raised 1000101/102/105/106/201/202/203/204. The dnscat2-like tunnel raised 1000103/201/203/204.
The slow tunnel (1 query every 2 s) raised 1000202/205. These stayed silent: 30 normal clients, telemetry
repeating names, 15 clients doing vendor hash lookups (1000206 only), 50 PTR lookups and 20 NXDOMAINs.

## Anomaly rules (new)

1000400 (dns_anomaly.lua) parses every UDP/53 packet itself, including packets Suricata's DNS parser
rejects, and gives each family a score of 0-100. The score is the highest tag weight plus 10 for every
other tag. The reason is in the alert as `dnsa_verdict`, for example:

```
s=90 t=/conflicting_answers/ side=r id=301 q=bank.example.com qt=1 len=77 ttl=64
```

(s = family score, t = tags, side = q query / r response, id = DNS ID, len = UDP payload, ttl = IP TTL)

| SID | Family | Fires at |
|---|---|---|
| 1000401 / 1000402 | crafted | >= 70 / 40-69 |
| 1000411 / 1000412 | malformed | >= 70 / 40-69 |
| 1000421 | spoof: two different answers to one query (injection / poisoning) | >= 90 |
| 1000422 | spoof: forged answer (question mismatch, reflection, TTL-differing duplicate) | 70-89 |
| 1000423 | spoof: suspicious answer (unsolicited, wrong ID, odd IP TTL, 0x20 case mismatch) | 40-69 |
| 1000431 / 1000432 | large / amplification | >= 60 / 40-59 |
| 1000441 / 1000442 | recon (fingerprinting / ANY, sweeps, NXDOMAIN bursts) | >= 60 / 40-59 |
| 1000424-1000427 | spoofed source 0.0.0.0/8 (see below) | IP header |
| 1000451-1000460 | VPN / tunnels on UDP 53 (see below) | fingerprint / handshake |
| 1000470-1000484 | VPN / proxy / tunnels on TCP 53 (see below) | fingerprint / handshake / app layer |
| 1000474 / 1000475 | AXFR / IXFR request | content |
| 1000476 | malformed DNS over TCP | Suricata decoder event |

Alert volume is capped with `threshold:type limit`: 1-3 alerts per source IP per 1-60 min,
depending on the rule. Spoof rules count per victim IP (by_dst) instead.

### Tags and weights

- **crafted**: qd_zero 80, qd_count 70, nonzero_padding 70, trailing_data_large 70,
  records_in_query 60, odd_opcode 60 (not QUERY / NOTIFY / UPDATE), binary_label 60,
  z_flag 50, odd_class 50, qtype_zero 50, axfr_over_udp 50, edns_multi 50, large_edns_data 50,
  aa/tc_in_query 40, many_additional 40, rcode_in_query 40, edns_version 40, trailing_data 40,
  response_qd_count 40, ra_in_query 30, compressed_query 30, edns_small 30, large_padding 30,
  txid_zero 25, edns_unknown_option 25
- **malformed**: ptr_loop 90, ptr_forward 80, name_too_long 70, label_type_reserved 70,
  short_packet 60, name_truncated 60, rr_truncated 60, rdata_past_end 60, oversize_no_edns 50,
  exceeds_edns_size 40, not_a_response 30
- **spoof**: conflicting_answers 90, reflection_victim 70 (10+ servers sending unsolicited answers
  to one host), question_mismatch 70, duplicate_ttl_differs 60, unsolicited_response 50,
  id_mismatch 50, answer_to_port53 40, ip_ttl_anomaly 40, case_mismatch 30
- **large**: very_large_query 60 (> 512), very_large_response 60 (> 4096), amplification 50
  (ANY with >= 1000 bytes at >= 20x, or >= 2000 bytes at >= 30x), large_query 40 (> 300),
  fragmented_response 40 (> 1472), many_records 40 (> 100), large_response 30 (> 1232)
- **recon**: server_fingerprint 60 (version.bind, hostname.bind, id.server ...), chaos_query 50,
  reverse_sweep 50 (256 different PTR in 5 min), any_query 40, nxdomain_burst 40 (100 different
  NXDOMAIN names under one domain in 5 min)
- **nondns**: wireguard 95, raw_ipv4 90, openvpn / dtls / quic 85, stun 80, not_dns 60

### What stays quiet (false-positive guards)

- EDNS cookies, padding (all-zero), Cisco Umbrella option 26946, and other registered options
- Windows dynamic UPDATE (opcode 5) and NOTIFY between servers
- DNSSEC answers up to the EDNS size the client asked for
- Identical duplicates from mirror / SPAN ports (only duplicates with a different TTL count)
- One-way sensors: an unsolicited answer only counts after the server has 5 answers that matched queries this sensor saw
- IP TTL anomaly needs 10 samples from a server, 90% of them with one TTL value, and a packet at least 5 away from it

## VPN / tunnels on port 53

There are two levels of confidence:

- **one side**: the client's first packets match the protocol's handshake format exactly. Per-protocol rules,
  priority 2, one alert per client per 5 min.
- **confirmed**: the server answered in the same protocol, and for most protocols it echoed the
  client's own ID back. These are 1000460 (UDP) and 1000482 (TCP), priority 1, once per flow. Treat a confirmed alert as a working VPN.

The verdict says which protocol it is and why. UDP shows it in `dnsa_verdict` as `vpn=<proto>/<one_side|confirmed>/<packets>`, for example
`vpn=wireguard/confirmed/2`. TCP shows it in `dnsv_verdict`, for example
`p=openvpn conf=confirmed why=openvpn_server_reset+session_echo len=28`.

### UDP 53 (dns_anomaly.lua, rule 1000400)

| SID | Protocol | Client fingerprint | Confirmation from the server (1000460) |
|---|---|---|---|
| 1000451 | WireGuard (also Tailscale, NetBird, Mullvad, Cloudflare WARP) | type 1/2/3 with exact sizes 148/92/64 and zero reserved bytes; type 4 data | response (92 bytes) whose receiver index = the initiator's sender index |
| 1000452 | OpenVPN | hard reset client v2/v3, key id 0, 14-1500 bytes, does not parse as DNS | hard reset server v2 |
| 1000453 | DTLS (AnyConnect, OpenConnect, Fortinet, GlobalProtect) | record type 20-23, version FEFF/FEFD | DTLS handshake record |
| 1000454 | QUIC (Hysteria, TUIC, MASQUE, QUIC proxies) | long header v1/v2, Initial of 1200 bytes or more | long header whose DCID = client's SCID |
| 1000455 | STUN / TURN | magic cookie 2112A442 | response with the same 12-byte transaction id |
| 1000456 | raw IPv4 / IPv6 in UDP | IPv4 with valid header checksum and length; IPv6 with matching payload length | raw IP back |
| 1000458 | IKE / IPsec | IKEv2 / IKEv1 header, length field = packet length, also after the NAT-T marker | reply with the same initiator SPI and a responder SPI |
| 1000459 | L2TP | control message, length = packet, first AVP = Message Type | L2TP control reply |
| 1000457 | unknown non-DNS | 3 or more packets on the flow that are not DNS | non-DNS in both directions |

Accuracy guards:

- **Fingerprint order**: the strong fingerprints (WireGuard, STUN, DTLS, QUIC, IKE, L2TP, raw IPv4) are exact
  structural matches. OpenVPN and raw IPv6 are only checked when the packet cannot be parsed as DNS.
- **Known VPN flows**: once a flow is known to be a VPN, its later packets are labelled with that protocol and not parsed as DNS.
  That stops VPN data packets from triggering the malformed / crafted DNS rules.
- **Single junk packet**: one junk packet on port 53 stays silent, and so does a resolver or forwarder that reuses one source port.
- **DNS IDs**: real DNS whose ID starts with VPN-like bytes (0x38.., 0x40.., 0x16fe, 0xc802) stays silent.

### TCP 53 (dns_vpn_tcp.lua, rule 1000477)

The engine only looks at payload packets in the first 16 KB of each connection (`dsize` and `stream_size` in the rule), so long DNS-over-TCP sessions cost nothing. Real DNS over TCP is recognised first and never alerts. That includes the 2-byte length sent in its own segment, pipelined queries, zone transfers and dynamic UPDATE.

| SID | What | Client side | Confirmation (1000482) |
|---|---|---|---|
| 1000478 | OpenVPN over TCP | length = rest of packet, hard reset v2/v3, session id | server hard reset, plus a session-id echo when tls-crypt isn't used |
| 1000479 | PPTP | magic 1A2B3C4D, Start-Control-Connection-Request | Start-Control-Connection-Reply |
| 1000480 | SOCKS4 / SOCKS5 proxy | SOCKS5 greeting (exact method list) / SOCKS4 request | SOCKS5 method reply / SOCKS4 grant |
| 1000481 | encrypted stream (Shadowsocks, VMess, obfs4 ...) | 48+ bytes, no DNS framing, entropy >= 85% of the maximum | server answer also random |
| 1000470 | TLS (SSTP, AnyConnect, Trojan, stunnel, Tor) | Suricata TLS parser | - |
| 1000471 | SSH (SSH tunnel, SOCKS over SSH) | Suricata SSH parser | - |
| 1000472 | other HTTP | Suricata HTTP parser (CONNECT and WebSocket excluded) | - |
| 1000483 | HTTP CONNECT proxy | method CONNECT | - |
| 1000484 | WebSocket tunnel (wstunnel, chisel, V2Ray-WS) | `websocket` in the request headers | - |
| 1000473 | unknown protocol | none of the above, not DNS | - |

## Spoofed source 0.0.0.0/8 (IPv4 only)

0.0.0.0/8 is never a valid source for DNS. Only DHCP clients use 0.0.0.0, and only on ports 68 -> 67. These rules use IP headers only, so Suricata
evaluates them just for packets from or to 0.0.0.0/8. They cost nothing on normal traffic.

| SID | Fires on | Counted per |
|---|---|---|
| 1000424 | UDP DNS query (QR=0, one question) from 0.0.0.0/8 to port 53 | victim server (by_dst) |
| 1000425 | any TCP packet from 0.0.0.0/8 to port 53 (SYN flood or stateless DNS over TCP) | victim server (by_dst) |
| 1000426 | a DNS server answered a 0.0.0.0/8 source over UDP | answering server (by_src) |
| 1000427 | a DNS server sent SYN-ACK / RST / data to a 0.0.0.0/8 source over TCP | answering server (by_src) |

1000426 and 1000427 mean the spoofed packets reached a server and it answered them. Look at that server's ACLs and rate limits.
A 1.0.0.1 client and PTR lookups for 0.0.0.0 names stay silent (tested).

## DNS on other ports - tagged, not alerted (local-dns-offport.rules)

The alerting files only look at port 53. This optional file handles DNS that Suricata parses on any
other port. Every rule in it is `noalert` and its header is `any !53 -> any !53`, so it never touches
port-53 traffic. Its engines also keep their own state, so nothing it sees changes a port-53 alert.

Suricata only parses DNS on the ports in `app-layer.protocols.dns.{udp,tcp}.detection-ports` (default: 53).
List the extra ports there (see Install). Until you do, this file matches nothing and costs nothing (tested).
Don't add 5353: that port is mDNS, and every mDNS flow on the LAN would be tagged.

| Flowbit | Meaning (same engine as) |
|---|---|
| dnsoff_seen | DNS on a port other than 53 |
| dnsoff_tunnel_high / dnsoff_tunnel_medium | tunnel confidence >= 70 / 45-69 (1000204 / 1000205) |
| dnsoff_tunnel_name | encoded / high-entropy query name (1000201) |
| dnsoff_tunnel_volume | many unique subdomains or high volume to one domain (1000202) |
| dnsoff_tunnel_answer | large binary / encoded answer (1000203) |
| dnsoff_crafted[_high] | crafted packet, score >= 40 [>= 70] |
| dnsoff_malformed[_high] | malformed packet, >= 40 [>= 70] |
| dnsoff_spoof[_high] | suspicious / forged answer, >= 40 [>= 70] |
| dnsoff_large[_high] | large / amplified, >= 40 [>= 60] |
| dnsoff_recon[_high] | ANY, CHAOS, sweeps, NXDOMAIN bursts, >= 40 [>= 60] |
| dnsoff_spoof_0net | DNS query from spoofed source 0.0.0.0/8 |

The flowbits, and the engines' details (dnst_why, dnst_samples, dnsa_verdict ...), are in `metadata` of the
eve `dns` events and of the `flow` event. Example flow event:

```json
{"event_type": "flow", "src_ip": "10.96.0.3", "dest_ip": "203.0.113.96", "dest_port": 5300, "app_proto": "dns",
 "metadata": {"flowbits": ["dnsoff_crafted", "dnsoff_crafted_high", "dnsoff_seen"],
              "flowvars": [{"dnsa_verdict": "s=70 t=/qd_count/ side=q id=4321 q=a.example.com qt=1 len=50 ttl=64"}]}}
```

Splunk (one flow event per connection, so this is the cheap place to search):

```
index=<your suricata index> event_type=flow "metadata.flowbits{}"="dnsoff_*"
| eval tags=mvfilter(match('metadata.flowbits{}', "^dnsoff_"))
| stats count dc(src_ip) as clients values(tags) as tags values(dest_port) as ports by dest_ip
| sort - count
```

Tested on 5300: a dnstt-like tunnel, normal queries, two-question and padded queries, ANY and version.bind
queries, two different answers to one query, a 0.0.0.0/8 query and DNS over TCP were all tagged correctly.
WireGuard on 5300 is not DNS, so it was not tagged. That gave 0 alerts and 0 port-53 flows with dnsoff tags, on 6.0.4 and 7.0.3,
single and multi-threaded.

Limits:
- These are tags in logs, not alerts, so nothing reaches the SOC alert queue unless you build a Splunk search on them.
- The VPN detection is not used here. Off-port VPN traffic is not DNS, so Suricata never parses it as DNS.

## Tuning (top of each Lua script)

| Script | Setting | Default | Notes |
|---|---|---|---|
| dns_tunnel_context.lua | WINDOW | 600 | seconds per client + domain |
| | MIN_EVIDENCE | 15 | queries before any confidence |
| | HI / MED | 70 / 45 | confidence levels for 1000204 / 1000205 |
| | FLOOD_CLIENTS / FLOOD_NAMES | 10 / 300 | multi-client domain (1000206) |
| | MULTI_HOLD | 86400 | how long a domain stays multi-client |
| | REPEAT_MIN / REPEAT_PCT | 20 / 50 | client repeating names = telemetry |
| dns_anomaly.lua | WINDOW | 300 | per-host counters |
| | SWEEP_PTR / NX_BURST | 256 / 100 | recon |
| | REFLECT_SERVERS / SOLICITED_MIN | 10 / 5 | spoofing |
| | TTL_SAMPLES / TTL_SHARE / TTL_DIFF | 10 / 0.9 / 5 | IP TTL baseline |
| | MAX_HOSTS | 20000 | memory guard per table per thread |
| | UNKNOWN_MIN | 3 | non-DNS packets before 1000457 |
| dns_vpn_tcp.lua | MAX_SERVER_PKTS | 4 | server packets checked for confirmation |
| | ENTROPY_MIN_LEN / ENTROPY_SHARE | 48 / 0.85 | encrypted-stream test |

Lower a family's alert level by editing the `flowint:dnsa_<family>,>=,N;` value in local-dns-anomaly.rules.
Tag weights are in the `W` table in dns_anomaly.lua.

## Threads (important for accuracy)

Lua state belongs to one worker thread. The checks inside one flow work in any runmode, because
their state is kept in flow variables. These are crafted, malformed, large, conflicting answers,
and all the VPN detection, including the confirmations. The counters that span many flows do not, because each worker counts
only what it sees. These are reverse_sweep, nxdomain_burst, reflection_victim, IP TTL baseline,
1000202 for slow tunnels, 1000205 and 1000206.

With the default flow hashing and 2 workers, the test missed 4 of those cases.
The fix is to send both directions of an IP pair to the same worker:

- **autofp runmode** (pcap, NFQ, PF_RING, AF_PACKET autofp): `autofp-scheduler: ippair` - tested on 6.0.4 and 7.0.3,
  115/115 with 4 and 8 workers
- **AF_PACKET workers**: `cluster-type: cluster_ebpf` with Suricata's `lb.bpf` (hashes on the IP pair), or
  NIC RSS set to hash on IPs only (`ethtool -N <if> rx-flow-hash udp4 sd`, and the same for tcp4/udp6/tcp6) with `cluster_qm`

1000206 counts clients on one domain. Clients behind one resolver share an IP pair, so the count stays together. Clients that query
directly are spread over workers, so with many workers 1000206 needs more clients before it fires.

## Limits

- The crafted / malformed / spoof / large checks are UDP only. On TCP 53 you get the VPN engine, AXFR / IXFR and malformed_data.
- **WireGuard has no TCP mode**. When it is wrapped in TCP (udp2raw, wstunnel), it shows up as encrypted (1000481) or WebSocket (1000484).
- **TLS VPNs**: inside TLS (SSTP, AnyConnect, Trojan) the VPN type can't be seen. 1000470 shows that TLS is on port 53, and the alert's tls.sni tells you where it goes.
- **tls-crypt**: OpenVPN with tls-crypt still matches on its opcode bytes, which are sent unencrypted. The session-id echo is missing, but it is still confirmed by the server reset.
- **No handshake seen**: a sensor that joins a long-running VPN after its handshake sees only data packets. WireGuard data still matches; OpenVPN data falls under unknown (1000457).
- DoH / DoT are encrypted, so these rules can't see them. Detect those through TLS SNI or JA3 / JA4 rules.
- QUIC on 53 is recognised from the client Initial (v1 / v2, 1,200 bytes or more). Flows with short headers only fall under "unknown".
- Spoof detection needs the sensor to see both the query and the answer. It does not cover forged answers that never cross the sensor.
- `invalid_opcode` is a 7.x-only decoder event, so it isn't used. The Lua odd_opcode tag covers both versions.
