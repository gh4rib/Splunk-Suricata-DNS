# ICMP / ICMPv6 anomaly and tunnel detection - Suricata 6 + Lua + Splunk 8.2.2

Detection first: nothing is carved and nothing is written to disk by the scripts. Every
ICMP packet is judged once by a Lua engine; the verdict (score, anomaly tags, tool, tunnel
target, MAC) rides along in the normal eve alert. Only where it pays off are packets logged,
as ordinary alerts with readable payload: the knock ping, the connection that follows a
knock, and ICMP sessions that carry a shell, a protocol, a file or encoded text.

Three files, all copied to the Suricata rule folder. Only the standard `$HOME_NET` /
`$EXTERNAL_NET` variables are used; nothing else has to be defined in `suricata.yaml`.

| File | Responsibility |
|---|---|
| `icmp-anomaly.rules` | **What to alert on and what to log.** 70 rules (SID 9200000-9200120). Rule 9200000 runs the engine on every ICMP packet without alerting. 33 Lua rules turn the engine's verdict into alerts: one per anomaly family (one per anomaly for ICMPv4 errors), the knock ping, NDP spoofing and the readable packets of watched ICMP sessions; 2 more Lua rules are silent feeders (watch, DNS correlation). 34 plain Suricata rules cover what needs counting across hosts or protocols: floods, sweeps, error patterns, DNS+ICMP on one host, the connection after a knock and its data, rogue routers and router inventory (2 of them are silent DNS feeders). |
| `icmp_anomaly.lua` | **The engine - the only code that reads packets.** For each ICMP/ICMPv6 packet it finds the ICMP header (also behind VLAN/GRE/ERSPAN/IPv6 extension headers), checks the payload (tunnel headers, carried protocols and files, text, entropy, encodings), the header (type, code, TTL, MTU, gateway, the packet quoted in errors, router-message rules) and the echo session (reply vs request, sizes, sequence, rate, direction, volume). It writes one verdict per packet into flowvar `icmp_anom` and flowint `icmp_score`, and keeps session counters in flowvar `icmp_state`. Settings (thresholds, weights, CPU guard) are at the top of the file. Writes no files and keeps no payload. |
| `icmp_anomaly_tag.lua` | **Cheap reader for the alerting rules.** Does no analysis and gets no packet data. It checks that the cached verdict belongs to the current packet (flow packet counter + timestamp) and tests the condition in the rule message: `[tag]`, `[a\|b]`, `[prefix_*]` or `[score>=N]`. Used so that 20+ alerting rules cost about 2 µs each instead of re-analysing the packet. |

Tested on Suricata 7.0.3 (LuaJIT) with a capture of ~1,700 crafted packets covering every
anomaly below, plus clean traffic that must stay silent: Windows, Linux, macOS, fping and
Cisco pings, `ping -l 1000`, IPv6 pings, real port-unreachable / time-exceeded /
frag-needed errors, an MPLS traceroute reply with RFC 4884 extensions, normal NS/NA/RS/RA
and MLD, a legitimate redirect and a legitimate RA. Clean traffic raised **no** alerts
(apart from the once-a-day inventory alerts 9200116-118, which are meant to fire). The Lua uses only Lua 5.1 features and the
Suricata 6/7 Lua API (`SCPacketTuple`, `SCPacketTimestamp`, `SCFlowStats`, `SCRuleMsg`,
`ScFlowvarGet/Set`, `ScFlowintSet`). Suricata 8 replaced this API, so the scripts would
need porting there.

---

## 1. Install

```bash
cp icmp-anomaly.rules icmp_anomaly.lua icmp_anomaly_tag.lua /var/lib/suricata/rules/   # default-rule-path
suricata --build-info | grep -i lua          # must say "yes"
```

`suricata.yaml`:

```yaml
rule-files:
  - suricata.rules
  - icmp-anomaly.rules
  - decoder-events.rules        # Suricata's own ICMP decoder events (section 9)

outputs:
  - eve-log:
      types:
        - alert:
            metadata: yes            # default is already yes - only make sure it is not "no"
            payload-printable: yes   # readable payload of the logged packets (knock, callback
                                     # session, watched ICMP sessions)
            payload: no              # base64 copy - Splunk 8.2.2 cannot decode it anyway
            packet: no               # optional: raw headers in base64

# Suricata 7.0.3+ only (Suricata 6 has no such switch, lua rules just work):
security:
  lua:
    allow-rules: true
```

Then `suricata -T -c /etc/suricata/suricata.yaml` and restart.

* Keep rule 9200000 (the engine) first in the file.
* `$HOME_NET` must include your **IPv6 ranges** too (e.g. `"[10.0.0.0/8,2001:db8:1::/48]"`),
  otherwise the IPv6 rules that use it (unreachable patterns, knock chain) never match.

### What `metadata: yes` does

`metadata` is an option of the **alert** type of the `eve-log` output. When it is on,
every alert in `eve.json` gets a `"metadata"` object holding the flow variables, flow
integers and flowbits that rules have set on that flow. The engine stores its verdict in
two such variables, so with `metadata` on an alert looks like this:

```json
"metadata": {"flowints": {"icmp_score": 100},
             "flowvars": [{"icmp_anom": "s=100 t=/ptunnel/reply_mismatch/... tool=ptunnel tgt=192.0.2.10:22 ..."}]}
```

With `metadata: no` you still get the alert (SID and message), but not the score, the
tags, the tool or the tunnel target. In Suricata 6 and 7 it is **on by default**: in the
stock `suricata.yaml` the line is commented out (`# metadata: no`) and the comment says
"Default yes". You only need to act if your config sets it to `no`. (This is not the
`metadata:` keyword inside rules, which is something else.)

One exception: Suricata hands **ICMPv4 errors and redirects** to the rules without a flow,
so nothing can be attached to their alerts. For them each anomaly has its own SID
(9200040-9200054), so the alert name alone says what was found.
* If you use suricata-update, put the files in `/etc/suricata/rules/` and add the rule
  file with `local:` in `update.yaml`; both `.lua` files must sit where Suricata loads
  rules from.
* xbits live in the host table: if `suricata.log` shows `host: memcap reached`, raise
  `host: memcap:`.
* Testing with `-r file.pcap`: add `--runmode single` so packets of different flows stay
  in order (the cross-protocol rules depend on order).

---

## 2. How it works

```
every ICMP packet
   |
   v
rule 9200000  icmp_anomaly.lua  (the only rule that reads the packet)
   |  - finds the ICMP header in the raw packet (VLAN/GRE/ERSPAN/IP-in-IP/IPv6 ext headers ok)
   |  - payload checks  (tool headers, carried protocol/file, text/shell, entropy, encodings)
   |  - header checks   (type/code, TTL/hop limit, MTU, gateway, quoted packet in errors)
   |  - session checks  (reply vs request, sizes, sequence, rate, direction, volume) kept
   |                     per flow in flowvar icmp_state
   v
verdict -> flowvar icmp_anom  +  flowint icmp_score      (both printed in eve "metadata")
   |
   v
alerting rules  icmp_anomaly_tag.lua  - condition in [brackets] in msg, e.g.
   [ptunnel|hans|inner_ip|pingtunnel|bpfdoor_magic]   [err_*]   [score>=70]
```

Example eve alert (Splunk sees it as is):

```json
"alert": {"signature_id": 9200001, "signature": "LOCAL ICMP-ANOM [ptunnel|hans|inner_ip|pingtunnel|bpfdoor_magic] ICMP tunnel tool", ...},
"metadata": {
  "flowints": {"icmp_score": 100},
  "flowvars": [
    {"icmp_anom": "s=100 t=/ptunnel/reply_mismatch/inner_ssh/tunnel_like/nonstock/ tool=ptunnel tgt=192.0.2.10:22 ent=0.74 len=49 ttl=64 rq=1 rp=1 mm=1 sv=1 by=98 k=..."},
    {"icmp_state": "rq=1,rp=1,mm=1,..."}
  ]
}
```

Verdict fields: `s` score 0-100, `t` tags, `tool`, `tgt` tunnel target (ip:port taken
from the tunnel header or inner packet), `file` file type, `q` quoted protocol:port (errors),
`dom` last two labels of a quoted DNS name, `mtu`, `gw` redirect gateway, `pfx` / `dns6` /
`life` prefix, RDNSS server and lifetime announced in an RA, `mac` / `oldmac` / `target`
MAC address announced in NDP (and the previous one when it changed), `ent` entropy
(0-1), `len` data length, `ttl` TTL/hop limit, and session counters `rq` requests,
`rp` replies, `mm` mismatched replies, `sv` distinct sizes, `by` bytes. `k` is an internal
packet key. `icmp_state` is the engine's working state (counters and hashes, no payload).

---

## 3. What it detects

Score = sum of tag weights (max 100). `tunnel_like` is added when the score is 40+ and at
least one tunnel-type tag is present.

### Tunnel tools and generic tunnel proof

| Tag | Meaning | Weight |
|---|---|---|
| `ptunnel` | ptunnel `D5 20 08 80` / ptunnel-ng `DE AD C0 DE` header; `tgt` = where the tunnel forwards (often SSH 22 / RDP 3389) | 60 |
| `hans` | Hans `hanc`/`hans` header; data messages carry an IP packet (`tgt`) | 60 |
| `inner_ip` | a complete IPv4/IPv6 packet as echo data (icmptunnel, raw-IP VPNs); `tgt` = inner destination | 60 |
| `pingtunnel` | pingtunnel-style session UUID or `ip:port` inside binary echo data | 50 |
| `bpfdoor_magic` | echo request starting `72 55` (BPFDoor ICMP magic, per public analyses) | 60 |
| `shell` | command shell text: Windows banner/prompt, `PS C:\`, `dir` output, `nt authority\`, `uid=`, `root@host:`, `/etc/passwd` lines (icmpsh, Nishang, custom) | 50 |
| `reply_mismatch` | echo reply data differs from the request. RFC 792/4443 says it must be identical; every tunnel breaks this, encrypted or not | 45 |
| `fixed_header` | same 4-byte header on 10+ packets while the rest changes: framing of an unknown tool | 25 |

### What the echo data carries

| Tag | Meaning | Weight |
|---|---|---|
| `inner_ssh/tls/http/smb/rdp/dns` | application protocol inside ICMP (at the start, after a tool header, or in the inner packet) | 25 |
| `file_magic` | file header: exe (MZ + PE), elf, zip/office, gzip, pdf, rar, 7z, ole, sqlite, PEM key, zstd, xz, bzip2 | 40 |
| `base64`, `hex` | encoded text as echo data | 30 |
| `high_entropy` | encrypted/compressed data (normalised entropy >= 0.85, 64+ bytes) | 25 |
| `ping_pattern` | Linux/BSD ping layout with a custom repeating pattern (`ping -p`, manual exfil) | 20 |
| `text` | other printable text (also some monitoring tools) | 15 |
| `os_mismatch` | Windows ping data with TTL <= 64, or Unix ping data with TTL 65-128: a tool imitating another OS | 20 |
| `echo_code` | echo with code != 0 (never sent by real ping tools) | 30 |
| `jumbo_echo` | echo data > 1472 bytes (fragmented ping) | 10 |
| `nonstock` | data that is not a stock ping pattern (no score on its own; feeds the knock rule) | 5 |
| `readable` | at least 60% printable (marker only; selects which packets of a watched session are logged) | 0 |

Stock patterns treated as normal: Windows/`Test-Connection` (`abcdefghijklmnopqrstuvw`),
iputils/BSD/macOS (timestamp + `10 11 12 ...`), one-byte fill (fping, nmap, hping,
tracert), timestamp + fill, short repeating device patterns (Cisco `0xABCD`), data <= 16 bytes.

### Echo session behaviour (per flow)

| Tag | Meaning | Weight |
|---|---|---|
| `size_variance` | 4+ different request sizes in 8+ requests (stock ping keeps one size; size-encoded covert channels and interactive tunnels vary) | 20 |
| `seq_anomaly` | sequence numbers jump instead of +1 (also allows Windows XP's +256): data hidden in the header | 20 |
| `one_way` | 50+ requests averaging > 100 bytes, never a reply: exfil to a silent listener | 20 |
| `reply_unsolicited` | 3+ replies in a flow that never had a request | 15 |
| `volume` | > 1 MB of echo data in one session | 25 |
| `high_rate` | 20+ requests less than 100 ms apart | 10 |
| `ttl_change` | TTL of one side changes by more than 2 several times (injected packets) | 10 |

### ICMP types and codes

| Tag | Meaning | Weight |
|---|---|---|
| `obsolete_type` | source quench, alternate address, info request/reply, address mask, types 30-40 | 25 |
| `unassigned_type` | IPv4 1, 2, 7, 19-29, 41, 44-255; IPv6 outside 1-4 / 128-155 | 30 |
| `bad_code` | code not defined for that type (e.g. type 17 code 77) | 25 |
| `type_data` | extra bytes in timestamp / info / address-mask / router-solicitation messages | 25 |
| `ts_values` | timestamp values that are not "ms since midnight UTC" and lack the non-standard bit | 20 |
| `timestamp`, `irdp`, `probe_echo`, `nodeinfo` | rare but legal types (score only) | 5-15 |

### ICMP errors (the quoted packet tells the truth)

| Tag | Meaning | Weight |
|---|---|---|
| `err_forged` | quoted source IP is not the host receiving the error (real errors go back to the sender; NAT rewrites both) | 40 |
| `err_noip` | quoted bytes are not an IP header (data disguised as an error) | 40 |
| `err_oversize` | error larger than RFC limits (576 B IPv4, 1280 B IPv6) | 35 |
| `err_extra_data` | more bytes than the quoted packet's own length, or a broken RFC 4884 extension | 30 |
| `err_about_err` | error about an ICMP error (RFC 1122 forbids) | 30 |
| `err_ttl` | time-exceeded whose quoted TTL is > 1 (the router only sends it at TTL 1) | 25 |
| `pmtu_nodf` | "fragmentation needed" for a packet without DF (impossible) | 30 |
| `pmtu_low` | Path MTU < 576 (IPv4) or < 1280 (IPv6): MTU reduction attack | 25 |
| `err_code_proto` | port-unreachable quoting TCP, protocol-unreachable quoting TCP/UDP/ICMP | 15 |
| `err_dns_tunnel` | quoted DNS query with a 30+ char label (refused DNSTT/iodine queries surface here); `dom` = base domain | 35 |
| `redirect_offlink` | redirect to a gateway outside the receiver's /16 (a gateway must be on-link) | 30 |
| `redirect_ttl` | redirect whose TTL is not an initial value (255/128/64/60/32): it crossed a router, but only the first-hop router may send redirects | 30 |
| `redirect_gw_bogus` | redirect to 0.0.0.0, broadcast, loopback, multicast/reserved, or to the receiver itself | 30 |

### ICMPv6 neighbour discovery / MLD

| Tag | Meaning | Weight |
|---|---|---|
| `ndp_hlim` | RS/RA/NS/NA/redirect with hop limit != 255: spoofed from off-link | 40 |
| `mld_hlim` | MLD with hop limit != 1 | 25 |
| `ndp_covert` | RS/NS/NA larger than normal, unknown option types, or zero-length options: data in NDP | 30 |
| `router_src` | router advertisement or IPv6 redirect from a non link-local source (RFC 4861 requires link-local): spoofed | 40 |
| `ra_flood_opts` | RA with more than 8 prefixes or 24 options (flood tools such as flood_router26) | 30 |
| `ra_lifetime0` | RA with router lifetime 0 (tells hosts to drop this router; legit at shutdown, also used to break routing) | 10 |
| `ndp_mac_change` | the same IPv6 address (neighbour advertisement target) or the same router (RA source) announced from a different MAC within an hour: NDP spoofing / a rogue router copying the real one's address. `mac=` new, `oldmac=` previous, `target=` the address | 40 |

For every RA the verdict also records the first announced prefix (`pfx=`), the DNS server
pushed with RDNSS (`dns6=`) and the router lifetime (`life=`), so Splunk can spot a new
prefix or DNS server without any router list.

### Native and correlation rules (no Lua)

| SID | Detects |
|---|---|
| 9200080-083 | sustained large echoes from/to one host, high echo rate, ICMP flood (counts across flows) |
| 9200084 | echo requests without data from one host (nmap `-PE`, masscan sweep) |
| 9200085 | timestamp requests (nmap `-PP`, clock leak) |
| 9200086 | IPv6 echo to multicast (link-local host discovery) |
| 9200087/088 | bad ICMP/ICMPv6 checksum (crafted packets; see tuning for checksum offload) |
| 9200076 / 074 | an internal host gets many port-unreachables (IPv4 / IPv6): it is UDP-scanning, or a tunnel/C2 keeps failing |
| 9200077 / 075 | an internal host is repeatedly blocked by a filter (admin-prohibited, IPv4 / IPv6): blocked callbacks |
| 9200078 | an internal host reaches many unreachable hosts/networks: scanning, worm |
| 9200079 | an internal host answers many UDP probes with port-unreachable: someone UDP-scans it |
| 9200090-094 | same host shows DNS-tunnel signs (long labels in its **queries**) and ICMP-tunnel signs within 6 h, either order |
| 9200100 | knock: odd echo from outside to an internal host, logged once per target per 2 min with its payload and verdict (priority 3) |
| 9200101/102 | callback: that internal host opens an outbound TCP connection (the SYN) or sends UDP (not 53/123) within 2 min - magic-packet backdoors such as BPFDoor |
| 9200105/107 | callback **to the knocker itself** (TCP / UDP): reverse shell - priority 1 |
| 9200106 | the knocker **connects in** to the knocked host within 2 min: bind shell / port opened by the knock - priority 1 |
| 9200103/104 | the first 10 data packets of any of these connections in each direction, as alerts, so their readable payload is in eve (see 5.12) |
| 9200110 | ICMP redirect arriving from outside `$HOME_NET` (redirects never cross a router) |
| 9200111 | ICMPv4 router advertisement (IRDP) |
| 9200113 | IPv6 Router Advertisement flood |
| 9200114 | IPv6 neighbour solicitation flood from one source (e.g. a router scanning a /64 - neighbour cache exhaustion) |
| 9200119 | network-wide neighbour solicitation flood (spoofing tools use a new source per packet) |
| 9200115 | network-wide flood of unsolicited neighbour advertisements to all nodes (NDP cache poisoning) |
| 9200116-118 | inventory: one low-priority alert per day per ICMP redirect sender, RA sender and IPv6 redirect sender. Splunk turns these into a list of known routers and flags new ones (5.11) - this replaces a hand-kept router list |

### Rule families (alerting SIDs)

| SID | Family | Fires on tags |
|---|---|---|
| 9200001 | ICMP tunnel tool | ptunnel, hans, inner_ip, pingtunnel, bpfdoor_magic |
| 9200002 | command shell in ICMP | shell |
| 9200003 | reply differs from request | reply_mismatch |
| 9200004 | protocol or file inside ICMP | inner_*, file_magic |
| 9200005 | encrypted data (3 packets / 2 min) | high_entropy |
| 9200015 | encoded, hidden or framed data | base64, hex, ping_pattern, fixed_header |
| 9200006 | crafted ping | os_mismatch, echo_code |
| 9200007 | abnormal echo session | size_variance, seq_anomaly, one_way, reply_unsolicited, volume |
| 9200008 | unusual type/code | obsolete_type, unassigned_type, bad_code, type_data, ts_values |
| 9200011 | forged/abnormal ICMPv6 error | err_*, pmtu_* |
| 9200012 | spoofed/abused NDP or MLD | ndp_hlim, mld_hlim, ndp_covert |
| 9200112 | spoofed/abused IPv6 router message | router_src, ra_flood_opts |
| 9200120 | NDP spoofing: address or router answered by another MAC | ndp_mac_change |
| 9200009 | **watched session data**: readable packets of an ICMP session in which 9200016 saw a tunnel tool, shell, carried protocol/file or encoded data (20 per side per 10 min) | readable |
| 9200013 / 014 | combined score >= 70 / >= 40 | any mix (catches several weak signs together) |

ICMPv4 errors and redirects, one SID per anomaly (no flow, so no metadata). They are counted
per **receiver** (the victim), because forged errors usually come from spoofed sources:

| SID | Anomaly | Type |
|---|---|---|
| 9200040 | unreachable quotes a packet the receiver did not send (`err_forged`) | 3 |
| 9200041 | unreachable without a quoted IP header (`err_noip`) | 3 |
| 9200042 | data appended to unreachable (`err_oversize`, `err_extra_data`) | 3 |
| 9200043 | error about an ICMP error (`err_about_err`) | 3 |
| 9200044 | forged fragmentation-needed (`pmtu_nodf`, `pmtu_low`) | 3 |
| 9200045 | code does not fit quoted protocol (`err_code_proto`) | 3 |
| 9200046 | unreachable quoting a tunnel-like DNS query (`err_dns_tunnel`) | 3 |
| 9200047 | time-exceeded quoting TTL above 1 (`err_ttl`) | 11 |
| 9200048 | forged or abused time-exceeded | 11 |
| 9200049 | redirect that crossed a router (`redirect_ttl`) | 5 |
| 9200050 | redirect to a bogus gateway (`redirect_gw_bogus`) | 5 |
| 9200051 | redirect to an off-link gateway (`redirect_offlink`) | 5 |
| 9200052 | forged redirect (quoted packet not sent by receiver) | 5 |
| 9200053 | forged or abused parameter-problem | 12 |
| 9200054 | source quench (deprecated) with abnormal content | 4 |

---

## 4. Performance and tuning

Measured on one core (Suricata 7.0.3, `--runmode single`), all rules loaded:
about **45-80 µs per ICMP packet** depending on the CPU, for both normal pings and
1000-byte tunnel traffic (roughly 12,000-20,000 ICMP packets/s per worker thread). The
per-anomaly ICMPv4 error rules only run on error packets (type filter), so they add
nothing to echo traffic. ICMP is usually a few hundred packets/s;
the 4.5 M packets in 4 h tunnel you saw earlier was ~310/s.

Settings at the top of `icmp_anomaly.lua`:

| Setting | Default | Effect |
|---|---|---|
| `ENT_HIGH` | 0.85 | entropy treated as encrypted (random ~0.95, text 0.55-0.75) |
| `VOLUME_BYTES` | 1000000 | bytes per echo session before `volume` |
| `DEEP_AFTER` / `DEEP_EVERY` | 200 / 10 | after 200 packets in one session, the content check runs on every 10th packet; reply matching and counters still see every packet |
| `PPS_BUDGET` | 5000 | per worker: above this many ICMP packets in one second (a flood) content checks pause for the rest of that second |
| `W` table | see section 3 | weight of each tag |

Expected false positives:

* `text` / `nonstock`: monitoring tools with their own payload (Nagios `check_icmp`, some
  SolarWinds/Zabbix setups). They only add score; if they push a host over 40, suppress:
  `suppress gen_id 1, sig_id 9200014, track by_src, ip 10.1.1.10` (threshold.config)
* `size_variance`: MTU test scripts (`ping -s` loops).
* `os_mismatch`: Windows hosts with DefaultTTL changed to 64 by hardening GPO.
* `reply_unsolicited` / `one_way`: asymmetric routing (sensor sees one direction).
* `reply_mismatch`: rare; some load balancers answer pings with their own data.
* 9200101/102: busy servers open outbound connections anyway - suppress by host or narrow
  `$HOME_NET` in those two rules.
* 9200084: your own vulnerability scanner.
* 9200076/074: busy DNS resolvers and syslog/SNMP collectors get port-unreachables from
  clients that went away; suppress them by IP.
* 9200078: monitoring hosts that ping/poll many devices that are down.
* 9200106: uptime services that ping and then test a port from the same IP. Their pings
  usually carry stock data and never trigger the knock, but suppress them if they do.
* 9200120 (`ndp_mac_change`): a replaced NIC, a VM moved without its MAC, or laptops with
  per-connection MAC randomization that keep the same link-local address. A real attack
  shows a *flip* (old MAC, attacker MAC, old MAC again) or hits the router address.
* 9200009 volume: at most 20 alerts per side per 10 minutes per host, and only for
  mostly-printable packets, so encrypted tunnels do not flood eve. Change `count` to log
  more or less of a session.
* 9200087/088: if Suricata runs on a host whose NIC offloads checksums (not on a mirror
  port), its own outgoing packets look broken; disable these two rules there.
* 9200049 (`redirect_ttl`): a router whose initial TTL is unusual (not 255/128/64/60/32);
  add the value to `REDIRECT_TTL` in `icmp_anomaly.lua`.
* 9200114/115: very large flat IPv6 segments after a switch reboot (many hosts doing
  neighbour discovery at once).

---

## 5. Splunk 8.2.2

Change `index=suricata` / `sourcetype` to yours. Your eve alerts are JSON at search time,
so `metadata.flowvars{}.icmp_anom` and `metadata.flowints.icmp_score` appear as fields.
ICMPv4 error/redirect alerts (9200040-9200054, 9200110, 9200116) have no metadata: use
`alert.signature` for them.

### 5.1 Search-time extractions (props.conf on the search head)

```ini
[suricata]
EXTRACT-icmp_anom  = "icmp_anom":"s=(?<icmp_score>\d+) t=/(?<icmp_tags>[^ "]*)
EXTRACT-icmp_tool  = "icmp_anom":"[^"]*? tool=(?<icmp_tool>[^ "]+)
EXTRACT-icmp_tgt   = "icmp_anom":"[^"]*? tgt=(?<icmp_tgt>[^ "]+)
EXTRACT-icmp_file  = "icmp_anom":"[^"]*? file=(?<icmp_file>[^ "]+)
EXTRACT-icmp_dom   = "icmp_anom":"[^"]*? dom=(?<icmp_dom>[^ "]+)
EXTRACT-icmp_by    = "icmp_anom":"[^"]*? by=(?<icmp_bytes>\d+)
```
In searches, `| makemv delim="/" icmp_tags` turns the tags into a multivalue field.

### 5.2 Fast overview (tstats on the IDS data model)

```spl
| tstats summariesonly=t count min(_time) as first max(_time) as last
    from datamodel=Intrusion_Detection.IDS_Attacks
    where IDS_Attacks.signature="LOCAL ICMP-ANOM*"
    by IDS_Attacks.src IDS_Attacks.dest IDS_Attacks.signature
| rename IDS_Attacks.* as * | convert ctime(first) ctime(last) | sort - count
```

Tools and tunnel targets straight from the tsidx terms (no raw events read):
```spl
| tstats count min(_time) as first max(_time) as last
    where index=suricata TERM(LOCAL) TERM(ICMP-ANOM) by PREFIX(tool=) PREFIX(tgt=) host
| rename "tool=" as tool, "tgt=" as tunnel_target
| convert ctime(first) ctime(last) | sort - count
```

Hosts with a high score in the last 24 h:
```spl
| tstats count where index=suricata TERM(s=100) OR TERM(s=90) OR TERM(s=85) OR TERM(s=80) OR TERM(s=75) OR TERM(s=70)
    by PREFIX(t=/) host
| rename "t=/" as tags | sort - count
```

### 5.3 Triage view (one row per host pair)

```spl
index=suricata event_type=alert alert.signature="LOCAL ICMP-ANOM*"
| makemv delim="/" icmp_tags
| stats count min(_time) as first max(_time) as last max(icmp_score) as max_score
        values(icmp_tags) as tags values(icmp_tool) as tool values(icmp_tgt) as tunnel_target
        values(icmp_file) as file_types values(icmp_dom) as dns_domain max(icmp_bytes) as session_bytes
        values(alert.signature) as families
        by src_ip dest_ip
| eval tags=mvfilter(tags!="nonstock" AND tags!="")
| convert ctime(first) ctime(last) | sort - max_score
```
`src_ip`/`dest_ip` are the two tunnel ends; `tunnel_target` is what the attacker reaches
through the tunnel (SSH, RDP, a C2), `session_bytes` how much moved.

### 5.4 One risk score per internal host (ICMP + DNS + flows)

```spl
index=suricata event_type=alert alert.signature="LOCAL ICMP-ANOM*"
| eval host_ip=if(cidrmatch("10.0.0.0/8",src_ip) OR cidrmatch("172.16.0.0/12",src_ip) OR cidrmatch("192.168.0.0/16",src_ip), src_ip, dest_ip)
| stats max(icmp_score) as score values(alert.signature) as why by host_ip
| eval signal="icmp"
| append
    [| tstats summariesonly=t count from datamodel=Network_Resolution.DNS by DNS.src DNS.query
     | eval label=mvindex(split('DNS.query',"."),0) | where len(label)>=40
     | stats dc(DNS.query) as long_names by DNS.src | where long_names>=20
     | eval host_ip='DNS.src', score=30, why="dns: ".long_names." names with 40+ char label", signal="dns"
     | fields host_ip score why signal]
| append
    [search index=suricata event_type=flow proto=ICMP
     | stats sum(flow.bytes_toserver) as b_out sum(flow.pkts_toserver) as p_out by src_ip
     | eval avg=round(b_out/p_out) | where p_out>500 AND avg>200
     | eval host_ip=src_ip, score=20, why="flow: ".p_out." pkts avg ".avg." B", signal="flow"
     | fields host_ip score why signal]
| stats sum(score) as risk dc(signal) as sources values(why) as why by host_ip
| where risk>=50 OR sources>=2 | sort - risk
```

### 5.5 Same host doing DNS and ICMP tunnelling (works without the sensor seeing client DNS)

```spl
| tstats summariesonly=t count from datamodel=Network_Resolution.DNS by DNS.src DNS.query
| rename DNS.* as *
| eval label=mvindex(split(query,"."),0) | where len(label)>=40
| rex field=query "(?<base_domain>[^.]+\.[^.]+)$"
| stats dc(query) as long_names values(base_domain) as domains by src
| join type=inner src
    [| tstats summariesonly=t count as icmp_alerts values(IDS_Attacks.signature) as icmp_families
        from datamodel=Intrusion_Detection.IDS_Attacks
        where IDS_Attacks.signature="LOCAL ICMP-ANOM*" by IDS_Attacks.src
     | rename IDS_Attacks.src as src]
| sort - long_names
```

### 5.6 Name of the tunnel server (ICMP peer seen in DNS answers)

```spl
index=stream sourcetype=stream:dns
    [search index=suricata event_type=alert alert.signature="LOCAL ICMP-ANOM*" icmp_score>=40
     | eval peer=if(cidrmatch("10.0.0.0/8",src_ip) OR cidrmatch("172.16.0.0/12",src_ip) OR cidrmatch("192.168.0.0/16",src_ip), dest_ip, src_ip)
     | dedup peer | rename peer as "host_addr{}" | fields "host_addr{}"]
| stats min(_time) as first_resolved values(query{}) as names dc(src_ip) as clients values(src_ip) as who by "host_addr{}"
| convert ctime(first_resolved)
```

### 5.7 Every log that saw a tunnel peer or target (tsidx only)

```spl
| tstats count min(_time) as first max(_time) as last where index=* TERM(192.0.2.10) by index sourcetype host
```
If the ptunnel proxy is inside your network it opens the real TCP connection to `tgt`:
```spl
index=suricata event_type=flow proto=TCP
    [search index=suricata event_type=alert icmp_tool=ptunnel* icmp_tgt=*
     | rex field=icmp_tgt "(?<dest_ip>[^:]+):(?<dest_port>\d+)"
     | dedup dest_ip dest_port | fields dest_ip dest_port]
| stats sum(flow.bytes_toserver) as out sum(flow.bytes_toclient) as in min(_time) as first by src_ip dest_ip dest_port
```

### 5.8 Behaviour from flow logs (no signature needed)

```spl
index=suricata event_type=flow proto=ICMP
| stats sum(flow.pkts_toserver) as p_out sum(flow.pkts_toclient) as p_in
        sum(flow.bytes_toserver) as b_out sum(flow.bytes_toclient) as b_in by src_ip dest_ip
| eval avg_out=round(b_out/p_out), avg_in=round(b_in/p_in), MB_out=round(b_out/1048576,2), MB_in=round(b_in/1048576,2)
| where (avg_out>200 OR avg_in>200) AND p_out>100 | sort - b_out
```
Beacon (steady keep-alive / poll):
```spl
index=suricata event_type=flow proto=ICMP icmp_type=8
| bin _time span=1m | stats sum(flow.pkts_toserver) as ppm by _time src_ip dest_ip
| stats count as minutes avg(ppm) as avg_ppm stdev(ppm) as sd_ppm by src_ip dest_ip
| where minutes>60 AND avg_ppm>10
| eval regular=if(sd_ppm<avg_ppm*0.3,"yes","no") | sort - minutes
```
Ping sweep (many destinations from one source):
```spl
index=suricata event_type=flow proto=ICMP icmp_type=8
| bin _time span=10m | stats dc(dest_ip) as targets by _time src_ip
| where targets>50 | sort - targets
```

### 5.9 New external ICMP peers (first-seen lookup, run daily)

```spl
index=suricata event_type=flow proto=ICMP earliest=-1d@d latest=@d
| eval internal_src=if(cidrmatch("10.0.0.0/8",src_ip) OR cidrmatch("172.16.0.0/12",src_ip) OR cidrmatch("192.168.0.0/16",src_ip),1,0)
| eval host_ip=if(internal_src=1,src_ip,dest_ip), peer=if(internal_src=1,dest_ip,src_ip)
| where NOT (cidrmatch("10.0.0.0/8",peer) OR cidrmatch("172.16.0.0/12",peer) OR cidrmatch("192.168.0.0/16",peer))
| stats min(_time) as first_seen max(_time) as last_seen sum(flow.bytes_toserver) as bytes by host_ip peer
| inputlookup append=t icmp_peers.csv
| stats min(first_seen) as first_seen max(last_seen) as last_seen sum(bytes) as bytes by host_ip peer
| outputlookup icmp_peers.csv
```
```spl
| inputlookup icmp_peers.csv
| where first_seen>=relative_time(now(),"-1d@d") AND bytes>1048576
| convert ctime(first_seen) ctime(last_seen) | sort - bytes
```

### 5.10 Endpoint side - which process built the tunnel

```spl
(index=wineventlog OR index=sysmon)
  ( (EventCode=4104 ("NetworkInformation.Ping" OR "Invoke-PowerShellIcmp" OR "IcmpSendEcho" OR "SendPingAsync"))
  OR (EventCode=1 (Image="*\\icmpsh*" OR Image="*\\ptunnel*" OR Image="*\\pingtunnel*" OR Image="*\\hans*"
                   OR CommandLine="*icmpsh*" OR CommandLine="*pingtunnel*" OR CommandLine="*Invoke-PowerShellIcmp*"
                   OR (Image="*\\ping.exe" CommandLine="* -l *" CommandLine="* -t*"))) )
| table _time host EventCode User Image CommandLine ScriptBlockText
```
Linux - `icmp_echo_ignore_all=1` is how icmptunnel and Hans servers stop the kernel
answering pings; on an internal host it means it was turned into a tunnel server:
```spl
index=linux (sourcetype=linux:audit OR sourcetype=sysmon:linux OR sourcetype=bash_history)
  ("icmp_echo_ignore_all" OR "ptunnel" OR "pingtunnel" OR "icmptunnel" OR "hans -"
   OR "hping3" OR "nping" OR "ping -p" OR "setcap cap_net_raw")
| table _time host user exe cmd _raw
```

### 5.11 Known routers and redirect senders (replaces a router list in suricata.yaml)

Build the list from the daily inventory alerts (schedule daily; the first run learns what
is normal):
```spl
index=suricata event_type=alert alert.signature_id IN (9200116, 9200117, 9200118) earliest=-1d@d latest=@d
| eval kind=case('alert.signature_id'=9200116,"icmp_redirect", 'alert.signature_id'=9200117,"ipv6_ra", true(),"ipv6_redirect")
| stats min(_time) as first_seen max(_time) as last_seen values(icmp_pfx) as prefixes values(icmp_dns6) as dns6 by kind src_ip
| inputlookup append=t icmp_routers.csv
| stats min(first_seen) as first_seen max(last_seen) as last_seen values(prefixes) as prefixes values(dns6) as dns6 by kind src_ip
| outputlookup icmp_routers.csv
```
New router or redirect sender seen in the last day (alert on this):
```spl
| inputlookup icmp_routers.csv
| where first_seen>=relative_time(now(),"-1d@d")
| convert ctime(first_seen) ctime(last_seen) | table kind src_ip first_seen prefixes dns6
```
New IPv6 prefix or RDNSS server announced (mitm6-style or rogue SLAAC):
```spl
index=suricata event_type=alert alert.signature_id=9200117
| stats min(_time) as first values(src_ip) as routers by icmp_pfx icmp_dns6
| where first>=relative_time(now(),"-1d")
| convert ctime(first)
```
Add to the search-head `props.conf` from 5.1:
```ini
EXTRACT-icmp_pfx  = "icmp_anom":"[^"]*? pfx=(?<icmp_pfx>[^ "]+)
EXTRACT-icmp_dns6 = "icmp_anom":"[^"]*? dns6=(?<icmp_dns6>[^ "]+)
```

### 5.12 Knock -> callback -> session as one incident

Why the callback alert (9200101) has no payload: it fires on the **TCP SYN**, the first
packet of the connection, and a SYN never carries data. Its `packet` field is the base64
of the SYN's Ethernet/IP/TCP headers (TTL, window size, TCP options - an OS/tool
fingerprint, but no content). To read it on any Linux box:
`echo '<packet value>' | base64 -d | xxd`. Splunk 8.2.2 has no built-in base64 decoding.

The content is in the alerts around it, all of them readable:
* 9200100 knock - `payload_printable` of the ping and the engine verdict (e.g. `bpfdoor_magic`)
* 9200103/104 - `payload_printable` of the first 10 data packets out / in of the callback
  connection, with the same `flow_id` as 9200101/102

One row per incident (knock, callback and session lines in time order):
```spl
index=suricata event_type=alert alert.signature_id>=9200100 alert.signature_id<=9200107
| eval sid='alert.signature_id'
| eval inbound=if(sid=9200100 OR sid=9200104 OR sid=9200106, 1, 0)
| eval host_ip=if(inbound=1, dest_ip, src_ip),
       peer=if(inbound=1, src_ip, dest_ip),
       peer_port=case(sid=9200100, null(), inbound=1, src_port, true(), dest_port)
| eval step=case(sid=9200100,"1-knock", sid=9200105 OR sid=9200107,"2-callback-to-knocker",
                 sid=9200106,"2-knocker-connects-in", sid=9200101 OR sid=9200102,"2-callback",
                 sid=9200103,"3-out", true(),"4-in")
| rex field=_raw "\"icmp_anom\":\"(?<verdict>[^\"]*?) k="
| eval line=strftime(_time,"%H:%M:%S")."  ".step."  ".peer.if(isnull(peer_port),"",":".peer_port)."  ".coalesce(payload_printable, verdict, "")
| sort 0 _time
| transaction host_ip maxspan=15m startswith=eval(step="1-knock") mvlist=t
| where mvcount(mvfilter(match(step,"^2-")))>0
| eval knocker=mvindex(peer,0)
| table _time host_ip knocker duration line
```
Add what Suricata's other logs know about the callback connection (same `flow_id`):
```spl
index=suricata event_type=alert alert.signature_id IN (9200101, 9200102, 9200105, 9200106, 9200107)
| table _time flow_id src_ip dest_ip dest_port proto
| join type=left flow_id
    [search index=suricata event_type IN (flow, tls, http, ssh, dns)
     | stats max(flow.bytes_toserver) as bytes_out max(flow.bytes_toclient) as bytes_in
             max(flow.age) as seconds values(app_proto) as app values(tls.sni) as tls_sni
             values(tls.ja3.hash) as ja3 values(http.hostname) as http_host
             values(ssh.client.software_version) as ssh_client by flow_id]
```
Fast check with tsidx which hosts had the full chain:
```spl
| tstats summariesonly=t count values(IDS_Attacks.signature) as steps
    from datamodel=Intrusion_Detection.IDS_Attacks
    where IDS_Attacks.signature IN ("LOCAL ICMP-ANOM*knock*", "LOCAL ICMP-ANOM callback*", "LOCAL ICMP-ANOM knocker*")
    by IDS_Attacks.dest IDS_Attacks.src _time span=15m
```

If the knock alert (9200100) is too noisy on internet-facing addresses, raise its
threshold or suppress known scanners; the callback rules still work, because the xbit is
set on every knock whether or not it is logged.

### 5.13 Read a watched ICMP session (shell commands and output)

```spl
index=suricata event_type=alert alert.signature_id IN (9200001, 9200002, 9200004, 9200015, 9200009)
| eval dir=case(icmp_type=0 OR icmp_type=129, "REPLY (commands / server data)",
                icmp_type=8 OR icmp_type=128, "REQUEST (output / client data)", true(), "type ".icmp_type)
| table _time flow_id src_ip dest_ip dir alert.signature payload_printable
| sort 0 flow_id _time
```
For icmpsh-style shells the **replies** carry the commands and the **requests** the output.

### 5.14 Failed and blocked connections behind the unreachable alerts

A real ICMP error carries the `flow_id` of the connection it answers (when the router quotes
the full TCP/UDP header - most do), so the original connection's details can be merged:
```spl
index=suricata event_type=alert alert.signature_id IN (9200074, 9200075, 9200076, 9200077, 9200078)
| stats count values(alert.signature) as pattern by dest_ip
| rename dest_ip as host_ip
| join type=left host_ip
    [search index=suricata event_type=alert icmp_type=3 (icmp_code=3 OR icmp_code=13 OR icmp_code=1 OR icmp_code=0) flow_id=*
     | rename dest_ip as host_ip
     | join type=left flow_id
         [search index=suricata event_type IN (flow, dns, tls)
          | stats values(dest_ip) as tried_ip values(dest_port) as tried_port values(app_proto) as app
                  values(dns.rrname) as dns_name values(tls.sni) as tls_sni by flow_id]
     | stats dc(flow_id) as failed_conns values(tried_ip) as tried_ips values(tried_port) as tried_ports
             values(dns_name) as dns_names values(tls_sni) as sni by host_ip]
| sort - failed_conns
```
`tried_ips` / `tried_ports` / `sni` show what the host was trying to reach - for blocked
callbacks (9200077) that is usually the C2 address.

### 5.15 IPv6 neighbour / router spoofing

```spl
index=suricata event_type=alert alert.signature_id IN (9200120, 9200112, 9200115, 9200119, 9200117)
| rex field=_raw "\"icmp_anom\":\"[^\"]*? mac=(?<mac>[^ \"]+)"
| rex field=_raw "\"icmp_anom\":\"[^\"]*? oldmac=(?<oldmac>[^ \"]+)"
| rex field=_raw "\"icmp_anom\":\"[^\"]*? target=(?<target>[^ \"]+)"
| eval address=coalesce(target, src_ip)
| stats min(_time) as first max(_time) as last values(alert.signature) as what
        values(mac) as macs values(oldmac) as previous_macs count by address
| convert ctime(first) ctime(last) | sort - count
```
The MAC in `macs` but not in `previous_macs` is the attacker's: find its switch port in the
MAC table (or its DHCP lease) to locate the machine.

### 5.16 Size of each ICMP tunnel session (alert + end-of-flow record)

```spl
index=suricata event_type=alert alert.signature_id IN (9200001, 9200003, 9200005, 9200007, 9200015)
| stats min(_time) as first values(alert.signature) as anomalies values(icmp_tool) as tool by flow_id src_ip dest_ip
| join type=left flow_id
    [search index=suricata event_type=flow proto IN (ICMP, IPv6-ICMP)
     | stats max(flow.pkts_toserver) as pkts_out max(flow.pkts_toclient) as pkts_in
             max(flow.bytes_toserver) as bytes_out max(flow.bytes_toclient) as bytes_in
             max(flow.age) as seconds by flow_id]
| eval MB=round((bytes_out+bytes_in)/1048576, 2)
| convert ctime(first) | sort - MB
```
The flow record is written when the ICMP flow times out, so very recent sessions may show
empty counters until then.

---

## 6. Suricata's own ICMP decoder events (enable `decoder-events.rules`)

They overlap with nothing above and cost almost nothing:
`SURICATA ICMPv4 unknown type` (2200024), `ICMPv4 unknown code` (2200025),
`ICMPv4 packet too small` (2200023), `ICMPv4 truncated packet` (2200026),
`ICMPv6 unknown type/code` (2200029/2200030), `ICMPv6 unassigned type` (2200108),
`ICMPv6 private experimentation type` (2200109), `ICMPv6 MLD hop limit not 1` (2200102),
`IPv4 with ICMPv6 header` (2200092), `IPv6 with ICMPv4 header` (2200090).

---

## 7. Limits (what this cannot see)

* **Timing channels** (data in the gaps between packets) and **covert data in IP ID / TOS**:
  no payload or header anomaly to find. The beacon search (5.8) helps a little.
* A tunnel that copies stock ping data and replies correctly, hiding only a few bits in
  sizes or sequence numbers, is caught only by `size_variance` / `seq_anomaly` once the
  session is long enough.
* Reply-vs-request checks need both directions on the same sensor.
* ICMPv4 errors/redirects that quote only 8 bytes of TCP (old routers) cannot be linked to
  the connection they answer (no `flow_id`); the alert itself still fires.
* `ndp_mac_change` memory is per worker thread: an address seen by one worker and spoofed
  on another is missed. Router advertisements to all nodes always land on one worker.
* Encrypted tunnels show *that* data is hidden and *where* it goes, not *what* it is.

## 8. Containment

* At the edge allow only echo (8/0), unreachable (3) and time-exceeded (11); drop 13-18,
  router adverts and unassigned types. Allow outbound echo only from monitoring hosts if
  you can.
* Drop or rate-limit echo with data > 64 bytes leaving the network.
* RA Guard on access switches stops rogue IPv6 router adverts at the port.
* On a Linux host: `ss -wap` shows the process that owns the raw ICMP socket.
