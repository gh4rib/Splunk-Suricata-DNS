-- dns_anomaly.lua
-- Wire-level DNS anomaly engine for local-dns-anomaly.rules (rule 1000400, noalert).
-- Reads the raw bytes of every UDP packet to or from port 53, both directions, and judges
-- it once: crafted, malformed, spoofed, oversized, reconnaissance, or not DNS at all
-- (VPN and other protocols on port 53). The verdict goes into flow variables; the family
-- rules of local-dns-anomaly.rules test them with `flowint:` keywords, so this is the
-- only code that reads packets.
--
-- Verdict (set on EVERY packet it sees, so it always describes the current packet):
--   flowints  dnsa_score     0-100, highest family weight of this packet
--             dnsa_crafted   0-100  crafted header / question / EDNS
--             dnsa_malformed 0-100  broken encoding
--             dnsa_spoof     0-100  forged or unsolicited answers
--             dnsa_large     0-100  oversized, amplified, fragmented
--             dnsa_recon     0-100  fingerprinting, ANY, reverse sweeps, NXDOMAIN bursts
--             dnsa_nondns    0-100  not DNS at all on port 53
--             dnsa_vpn       what it is instead: 1 WireGuard, 2 OpenVPN, 3 DTLS, 4 QUIC,
--                            5 STUN/TURN, 6 raw IPv4/IPv6 packet, 7 IKE/IPsec, 8 L2TP,
--                            9 unknown (only after 3 non-DNS packets on the flow)
--             dnsa_vpn_new   1 on the packet that CONFIRMS a VPN: the other side answered in
--                            the same protocol (WireGuard response with the initiator's index,
--                            OpenVPN server reset, IKE reply with the same SPI, QUIC / STUN
--                            echoing the client's ID, DTLS server hello, L2TP reply, raw IP
--                            both ways, or unknown non-DNS both ways)
--             dnsa_len       DNS payload length
--   flowvars  dnsa_verdict   "s=<score> t=/tags/ side=q|r id=<dns id> q=<name> qt=<type> len=<n> ttl=<ip ttl>
--                            [vpn=<proto>/<one_side|confirmed>/<packets>]"
--             dnsa_q, dnsa_a working state of this flow (queries seen, answers seen)
--             dnsa_vpnst     VPN state of this flow: proto|key|initiator|confirmed|both|packets
--
-- No address groups: client and server are taken from the ports (53 = server side).
-- UDP only (TCP 53 is covered by dns_vpn_tcp.lua and the plain rules). No payload is stored.
-- rev 2: IKE/IPsec, L2TP, raw IPv6, IPv4 checksum check, per-flow VPN state with handshake
--        confirmation, unknown protocols need 3 non-DNS packets.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build). Lua 5.1 syntax, no bit library needed.

local SCRIPT_NAME = "dns_anomaly.lua"

---------------------------------------------------------------- settings
local WINDOW          = 300    -- seconds for per-host counters (sweeps, bursts, reflection)
local SWEEP_PTR       = 256    -- different reverse lookups by one client = reverse sweep
local NX_BURST        = 100    -- different NXDOMAIN names under one domain for one client
local REFLECT_SERVERS = 10     -- different servers sending unsolicited answers to one host
local SOLICITED_MIN   = 5      -- answers to seen queries before a server's unsolicited
                               -- answers count as forged (protects one-way sensors)
local TTL_SAMPLES     = 10     -- IP TTL baseline per server ...
local TTL_SHARE       = 0.9    -- ... must be this stable ...
local TTL_DIFF        = 5      -- ... and the odd packet this far off
local KEEP_Q          = 8      -- queries / answers remembered per flow
local MAX_HOSTS       = 20000  -- memory guard per table per thread
local MAX_PARSE       = 65535
-- DNS server port (the rule headers decide where the engine runs; any other port is
-- treated as "no server port" and the side is taken from the DNS QR bit)
local DNS_PORT = { [53] = true }
local UNKNOWN_MIN     = 3      -- non-DNS packets of an unknown protocol before 1000457 fires

-- weights (0-100); a family's value is its highest weight, +10 per extra tag (max 100)
local W = {
  -- crafted
  qd_zero = 80, qd_count = 70, records_in_query = 60, many_additional = 40, odd_opcode = 60,
  aa_in_query = 40, tc_in_query = 40, ra_in_query = 30, z_flag = 50, rcode_in_query = 40,
  txid_zero = 25, compressed_query = 30, binary_label = 60, odd_class = 50, qtype_zero = 50,
  axfr_over_udp = 50, trailing_data = 40, trailing_data_large = 70, edns_small = 30,
  edns_version = 40, edns_multi = 50, edns_unknown_option = 25, nonzero_padding = 70,
  large_padding = 30, large_edns_data = 50, response_qd_count = 40,
  -- malformed
  short_packet = 60, name_truncated = 60, rr_truncated = 60, rdata_past_end = 60,
  ptr_forward = 80, ptr_loop = 90, name_too_long = 70, label_type_reserved = 70,
  not_a_response = 30, oversize_no_edns = 50, exceeds_edns_size = 40,
  -- spoofed
  unsolicited_response = 50, reflection_victim = 70, answer_to_port53 = 40, id_mismatch = 50, question_mismatch = 70,
  case_mismatch = 30, conflicting_answers = 90, duplicate_ttl_differs = 60, ip_ttl_anomaly = 40,
  -- large
  large_query = 40, very_large_query = 60, large_response = 30, fragmented_response = 40,
  very_large_response = 60, amplification = 50, many_records = 40,
  -- recon
  chaos_query = 50, server_fingerprint = 60, any_query = 40, reverse_sweep = 50, nxdomain_burst = 40,
  -- not DNS
  wireguard = 95, openvpn = 85, dtls = 85, quic = 85, stun = 80, raw_ipv4 = 90, raw_ipv6 = 85,
  ike = 90, l2tp = 85, not_dns = 60,
}
local FAMILY = {
  qd_zero = "crafted", qd_count = "crafted", records_in_query = "crafted", many_additional = "crafted",
  odd_opcode = "crafted", aa_in_query = "crafted", tc_in_query = "crafted", ra_in_query = "crafted",
  z_flag = "crafted", rcode_in_query = "crafted", txid_zero = "crafted", compressed_query = "crafted",
  binary_label = "crafted", odd_class = "crafted", qtype_zero = "crafted", axfr_over_udp = "crafted",
  trailing_data = "crafted", trailing_data_large = "crafted", edns_small = "crafted", edns_version = "crafted",
  edns_multi = "crafted", edns_unknown_option = "crafted", nonzero_padding = "crafted", large_padding = "crafted",
  large_edns_data = "crafted", response_qd_count = "crafted",
  short_packet = "malformed", name_truncated = "malformed", rr_truncated = "malformed", rdata_past_end = "malformed",
  ptr_forward = "malformed", ptr_loop = "malformed", name_too_long = "malformed", label_type_reserved = "malformed",
  not_a_response = "malformed", oversize_no_edns = "malformed", exceeds_edns_size = "malformed",
  unsolicited_response = "spoof", reflection_victim = "spoof", answer_to_port53 = "spoof", id_mismatch = "spoof", question_mismatch = "spoof",
  case_mismatch = "spoof", conflicting_answers = "spoof", duplicate_ttl_differs = "spoof", ip_ttl_anomaly = "spoof",
  large_query = "large", very_large_query = "large", large_response = "large", fragmented_response = "large",
  very_large_response = "large", amplification = "large", many_records = "large",
  chaos_query = "recon", server_fingerprint = "recon", any_query = "recon", reverse_sweep = "recon",
  nxdomain_burst = "recon",
  wireguard = "nondns", openvpn = "nondns", dtls = "nondns", quic = "nondns", stun = "nondns",
  raw_ipv4 = "nondns", raw_ipv6 = "nondns", ike = "nondns", l2tp = "nondns", not_dns = "nondns",
}
local VPN_CODE = { wireguard = 1, openvpn = 2, dtls = 3, quic = 4, stun = 5, raw_ipv4 = 6, raw_ipv6 = 6,
                   ike = 7, l2tp = 8, not_dns = 9 }
-- protocols recognised by a strong fingerprint: once a flow is one of these, every packet
-- that still fits the protocol is labelled with it without parsing it as DNS
local STRONG_STATE = { wireguard = true, stun = true, dtls = true, quic = true, ike = true,
                       l2tp = true, raw_ipv4 = true }
-- EDNS option codes seen in normal traffic (26946 = Cisco Umbrella / OpenDNS device id)
local KNOWN_OPT = { [3]=1,[5]=1,[6]=1,[7]=1,[8]=1,[9]=1,[10]=1,[11]=1,[12]=1,[13]=1,[14]=1,[15]=1,
                    [16]=1,[17]=1,[18]=1,[19]=1,[20]=1,[26946]=1 }
local CHAOS_NAMES = { ["version.bind"]=1, ["hostname.bind"]=1, ["id.server"]=1, ["version.server"]=1, ["authors.bind"]=1 }
local CC_SLD = { co = true, com = true, net = true, org = true, ac = true, gov = true,
                 edu = true, mil = true, sch = true, id = true, ne = true, go = true, ["or"] = true }

---------------------------------------------------------------- byte helpers
local sbyte, ssub, floor = string.byte, string.sub, math.floor
local function u16(s, i) local a, b = sbyte(s, i, i + 1); if not b then return nil end return a * 256 + b end
local function u32(s, i) local a, b, c, d = sbyte(s, i, i + 3); if not d then return nil end return ((a * 256 + b) * 256 + c) * 256 + d end

local function hash(s)                          -- djb2, kept in 32 bits
    local h = 5381
    for i = 1, #s do h = (h * 33 + sbyte(s, i)) % 4294967296 end
    return h
end

-- read a domain name at pos (1-based); returns name, position after it, error, binary, compressed
local function read_name(s, pos)
    local labels, p, endpos, jumps, total, binary, comp = {}, pos, nil, 0, 0, false, false
    while true do
        local len = sbyte(s, p)
        if not len then return nil, nil, "name_truncated" end
        if len == 0 then
            if not endpos then endpos = p + 1 end
            break
        end
        local kind = floor(len / 64)
        if kind == 3 then
            local b2 = sbyte(s, p + 1)
            if not b2 then return nil, nil, "name_truncated" end
            local off = (len - 192) * 256 + b2 + 1
            if off >= p then return nil, nil, "ptr_forward" end
            jumps = jumps + 1
            if jumps > 20 then return nil, nil, "ptr_loop" end
            comp = true
            if not endpos then endpos = p + 2 end
            p = off
        elseif kind == 0 then
            local lab = ssub(s, p + 1, p + len)
            if #lab < len then return nil, nil, "name_truncated" end
            if string.find(lab, "[%z\1-\31\127-\255]") then binary = true end
            labels[#labels + 1] = lab
            total = total + len + 1
            if total > 255 then return nil, nil, "name_too_long" end
            p = p + len + 1
        else
            return nil, nil, "label_type_reserved"
        end
    end
    return table.concat(labels, "."), endpos, nil, binary, comp
end

-- read one resource record; returns rr table and next position, or nil + error
local function read_rr(s, pos)
    local name, np, err = read_name(s, pos)
    if err then return nil, err end
    if np + 9 > #s then return nil, "rr_truncated" end
    local rr = { name = name, type = u16(s, np), class = u16(s, np + 2), ttl = u32(s, np + 4),
                 rdlen = u16(s, np + 8), rpos = np + 10 }
    if rr.rpos + rr.rdlen - 1 > #s then return nil, "rdata_past_end" end
    return rr, nil, rr.rpos + rr.rdlen
end

-- IP TTL / hop limit from the raw packet (Ethernet, 802.1Q / QinQ, or raw IP)
local function ip_ttl(raw)
    if not raw or #raw < 20 then return nil end
    local off, et = 15, u16(raw, 13)
    if et == 0x0800 or et == 0x86DD or et == 0x8100 or et == 0x88A8 then
        while et == 0x8100 or et == 0x88A8 do et = u16(raw, off + 2); off = off + 4 end
    else
        local v = floor(sbyte(raw, 1) / 16)
        off = 1
        if v == 4 then et = 0x0800 elseif v == 6 then et = 0x86DD else return nil end
    end
    if et == 0x0800 and floor((sbyte(raw, off) or 0) / 16) == 4 then return sbyte(raw, off + 8) end
    if et == 0x86DD and floor((sbyte(raw, off) or 0) / 16) == 6 then return sbyte(raw, off + 7) end
    return nil
end

local function parent_of(name)
    local labels = {}
    for l in string.gmatch(name, "[^.]+") do labels[#labels + 1] = l end
    local n = #labels
    if n < 2 then return name end
    local keep = 2
    if n >= 3 and #labels[n] == 2 and CC_SLD[labels[n - 1]] then keep = 3 end
    if keep > n then keep = n end
    return table.concat(labels, ".", n - keep + 1, n)
end

---------------------------------------------------------------- non-DNS fingerprints
local STUN_COOKIE, ZERO4, ZERO8 = "\33\18\164\66", "\0\0\0\0", "\0\0\0\0\0\0\0\0"

local function hex(s)
    return (string.gsub(s, ".", function(c) return string.format("%02x", sbyte(c)) end))
end

-- IPv4 packet with a correct header checksum and total length = payload length
local function ipv4_ok(p, n)
    local b1 = sbyte(p, 1)
    if not b1 or n < 20 or floor(b1 / 16) ~= 4 then return false end
    local ihl = (b1 % 16) * 4
    if ihl < 20 or ihl > n or u16(p, 3) ~= n then return false end
    local s = 0
    for i = 1, ihl, 2 do s = s + u16(p, i) end
    while s > 65535 do s = (s % 65536) + floor(s / 65536) end
    return s == 65535
end
-- IPv6 packet: payload length = payload - 40 and a common next header
local function ipv6_ok(p, n)
    if n < 48 or floor(sbyte(p, 1) / 16) ~= 6 or u16(p, 5) ~= n - 40 then return false end
    local nh = sbyte(p, 7)
    return nh == 6 or nh == 17 or nh == 58 or nh == 0 or nh == 43 or nh == 44 or nh == 60
end

-- IKE / ISAKMP header at offset o (o = 5 after the NAT-T non-ESP marker)
-- returns initiator SPI, responder SPI
local function ike_at(p, o)
    local n = #p - o + 1
    if n < 28 then return nil end
    local ver, ex = sbyte(p, o + 17), sbyte(p, o + 18)
    if ver == 0x20 then
        if ex < 34 or ex > 37 then return nil end            -- IKE_SA_INIT .. INFORMATIONAL
    elseif ver == 0x10 then
        if ex ~= 2 and ex ~= 4 and ex ~= 5 and ex ~= 32 then return nil end   -- main, aggressive, info, quick
    else return nil end
    if u32(p, o + 24) ~= n then return nil end               -- IKE length field = packet length
    local spi_i = ssub(p, o, o + 7)
    if spi_i == ZERO8 then return nil end
    return spi_i, ssub(p, o + 8, o + 15)
end
local function ike_any(p)
    local i, r = ike_at(p, 1)
    if not i and ssub(p, 1, 4) == ZERO4 then i, r = ike_at(p, 5) end
    return i, r
end

-- QUIC long header: destination and source connection IDs
local function quic_ids(p)
    local dl = sbyte(p, 6)
    if not dl or dl > 20 then return nil end
    local sl = sbyte(p, 7 + dl)
    if not sl or sl > 20 or 7 + dl + sl > #p then return nil end
    return ssub(p, 7, 6 + dl), ssub(p, 8 + dl, 7 + dl + sl)
end

-- strong: checked before parsing as DNS; weak: only when it does not parse as DNS
local function fp_strong(p)
    local n = #p
    local b1, b2, b3, b4 = sbyte(p, 1, 4)
    if n >= 4 and b2 == 0 and b3 == 0 and b4 == 0 then
        if (b1 == 1 and n == 148) or (b1 == 2 and n == 92) or (b1 == 3 and n == 64) then return "wireguard" end
    end
    if n >= 20 and ssub(p, 5, 8) == STUN_COOKIE then return "stun" end
    if n >= 13 and b1 >= 20 and b1 <= 23 and b2 == 254 and (b3 == 255 or b3 == 253) then return "dtls" end
    if n >= 1200 and floor(b1 / 64) == 3 then
        local v = ssub(p, 2, 5)
        if v == "\0\0\0\1" or v == "\107\51\67\207" then return "quic" end
    end
    if n >= 28 and ike_any(p) then return "ike" end
    -- L2TPv2 control message: T,L,S bits, version 2, length = packet, first AVP = Message Type
    if n >= 20 and b1 == 0xC8 and b2 % 16 == 2 and u16(p, 3) == n and floor(u16(p, 13) / 32768) == 1
       and u16(p, 13) % 1024 == 8 and u16(p, 15) == 0 and u16(p, 17) == 0 then
        local mt = u16(p, 19)
        if mt >= 1 and mt <= 16 then return "l2tp" end
    end
    if ipv4_ok(p, n) then return "raw_ipv4" end
    return nil
end

local function fp_weak(p)
    local n = #p
    local b1, b2, b3, b4 = sbyte(p, 1, 4)
    if n >= 32 and b1 == 4 and b2 == 0 and b3 == 0 and b4 == 0 and (n - 16) % 16 == 0 then return "wireguard" end
    if ipv6_ok(p, n) then return "raw_ipv6" end
    local op = floor(b1 / 8)
    if (op == 7 or op == 8 or op == 10) and b1 % 8 == 0 and n >= 14 and n <= 1500 then return "openvpn" end
    return nil
end

-- the ID the other side must echo to confirm the handshake ("" = no ID, other checks apply)
local function vpn_key(proto, p)
    local n, b1 = #p, sbyte(p, 1)
    if proto == "wireguard" and b1 == 1 and n == 148 then return hex(ssub(p, 5, 8)) end   -- sender index
    if proto == "openvpn" then
        local op = floor(b1 / 8)
        if op == 7 or op == 10 then return hex(ssub(p, 2, 9)) end                         -- session id
    end
    if proto == "quic" then local _, sc = quic_ids(p); if sc then return hex(sc) end end  -- client SCID
    if proto == "stun" then return hex(ssub(p, 9, 20)) end                                -- transaction id
    if proto == "ike" then local i = ike_any(p); if i then return hex(i) end end          -- initiator SPI
    return ""
end

-- does this packet from the OTHER side answer the handshake in the same protocol?
local function vpn_confirm(st, p)
    local n = #p
    local b1, b2, b3, b4 = sbyte(p, 1, 4)
    local pr = st.proto
    if pr == "wireguard" then
        if st.key ~= "" then
            return b1 == 2 and n == 92 and b2 == 0 and b3 == 0 and b4 == 0 and hex(ssub(p, 9, 12)) == st.key
        end
        return n >= 32 and b1 == 4 and b2 == 0 and b3 == 0 and b4 == 0 and (n - 16) % 16 == 0
    elseif pr == "openvpn" then
        return n >= 14 and b1 == 64                      -- P_CONTROL_HARD_RESET_SERVER_V2, key id 0
    elseif pr == "dtls" then
        return n >= 13 and b1 == 22 and b2 == 254 and (b3 == 255 or b3 == 253)
    elseif pr == "quic" then
        if n < 7 or floor(b1 / 128) ~= 1 then return false end
        local dc = quic_ids(p)
        return dc ~= nil and hex(dc) == st.key           -- server's DCID = client's SCID
    elseif pr == "stun" then
        return n >= 20 and ssub(p, 5, 8) == STUN_COOKIE and floor(u16(p, 1) / 256) % 2 == 1
               and hex(ssub(p, 9, 20)) == st.key          -- response with the same transaction id
    elseif pr == "ike" then
        local i, r = ike_any(p)
        return i ~= nil and hex(i) == st.key and r ~= ZERO8   -- responder filled in its SPI
    elseif pr == "l2tp" then
        return n >= 12 and b1 == 0xC8 and b2 % 16 == 2 and u16(p, 3) == n
    elseif pr == "raw_ipv4" or pr == "raw_ipv6" then
        return ipv4_ok(p, n) or ipv6_ok(p, n)
    end
    return false
end

-- does a later packet still fit the flow's (strong) protocol?
local function vpn_cont(st, p)
    local n = #p
    local b1, b2, b3, b4 = sbyte(p, 1, 4)
    local pr = st.proto
    if n < 4 then return false end
    if pr == "wireguard" then return b1 >= 1 and b1 <= 4 and b2 == 0 and b3 == 0 and b4 == 0 end
    if pr == "stun" then return (n >= 20 and ssub(p, 5, 8) == STUN_COOKIE) or (b1 >= 64 and b1 <= 127) end
    if pr == "dtls" then return n >= 13 and b1 >= 20 and b1 <= 25 and b2 == 254 end
    if pr == "quic" then return floor(b1 / 64) % 2 == 1 end      -- QUIC fixed bit
    if pr == "ike" then return ike_any(p) ~= nil or (n >= 16 and ssub(p, 1, 4) ~= ZERO4) end  -- IKE or ESP
    if pr == "l2tp" then return b2 % 16 == 2 end
    if pr == "raw_ipv4" then return ipv4_ok(p, n) or ipv6_ok(p, n) end
    return false
end

---------------------------------------------------------------- per-thread state
local now_s = 0
local ptr_seen, nx_seen, servers, victims = {}, {}, {}, {}
local n_ptr, n_nx, n_srv, n_vic, calls = 0, 0, 0, 0, 0

local function windowed(tbl, key, counter_name)
    local e = tbl[key]
    if not e or now_s - e.start > WINDOW then
        if not e then
            if counter_name == "ptr" then n_ptr = n_ptr + 1 elseif counter_name == "nx" then n_nx = n_nx + 1
            elseif counter_name == "vic" then n_vic = n_vic + 1 end
        end
        e = { start = now_s, set = {}, n = 0, done = false }
        tbl[key] = e
    end
    return e
end

local function sweep()
    for _, t in ipairs({ ptr_seen, nx_seen, victims }) do
        for k, e in pairs(t) do if now_s - e.start > WINDOW then t[k] = nil end end
    end
    n_ptr, n_nx, n_vic = 0, 0, 0
    for _ in pairs(ptr_seen) do n_ptr = n_ptr + 1 end
    for _ in pairs(nx_seen) do n_nx = n_nx + 1 end
    for _ in pairs(victims) do n_vic = n_vic + 1 end
    if n_ptr > MAX_HOSTS then ptr_seen = {}; n_ptr = 0 end
    if n_nx > MAX_HOSTS then nx_seen = {}; n_nx = 0 end
    if n_vic > MAX_HOSTS then victims = {}; n_vic = 0 end
    if n_srv > MAX_HOSTS then servers = {}; n_srv = 0 end
end

---------------------------------------------------------------- flow state (shared by both directions)
local V = { "dnsa_verdict", "dnsa_q", "dnsa_a", "dnsa_vpnst" }
local I = { "dnsa_score", "dnsa_crafted", "dnsa_malformed", "dnsa_spoof", "dnsa_large",
            "dnsa_recon", "dnsa_nondns", "dnsa_vpn", "dnsa_len", "dnsa_vpn_new" }
local VI, II = {}, {}
for i, v in ipairs(V) do VI[v] = i - 1 end
for i, v in ipairs(I) do II[v] = i - 1 end
local getvar = SCFlowvarGet or ScFlowvarGet
local function setvar(n, s) s = tostring(s); SCFlowvarSet(VI[n], s, #s) end
local function getv(n) if not getvar then return nil end local ok, v = pcall(getvar, VI[n]); if ok then return v end return nil end
local function setint(n, v) SCFlowintSet(II[n], floor(v)) end

-- dnsa_q entries: id,exact_hash,lower_hash,qtype,edns_size,len ; dnsa_a entries: id,answer_hash,ip_ttl
local function parse_list(s)
    local out = {}
    if not s or s == "" then return out end
    for item in string.gmatch(s, "[^;]+") do
        local f = {}
        for x in string.gmatch(item, "[^,]+") do f[#f + 1] = tonumber(x) or 0 end
        out[#out + 1] = f
    end
    return out
end
local function push_list(s, entry)
    local items = {}
    if s and s ~= "" then for item in string.gmatch(s, "[^;]+") do items[#items + 1] = item end end
    for _, it in ipairs(items) do if it == entry then return s end end   -- same packet seen twice
    items[#items + 1] = entry
    while #items > KEEP_Q do table.remove(items, 1) end
    return table.concat(items, ";")
end

-- VPN state of the flow: proto|key|initiator ip|confirmed|both sides seen|packets
local function vpn_get()
    local s = getv("dnsa_vpnst")
    if not s or s == "" then return nil end
    local pr, key, ip, ok, both, cnt = string.match(s, "^([^|]+)|([^|]*)|([^|]+)|(%d)|(%d)|(%d+)$")
    if not pr then return nil end
    return { proto = pr, key = key, ip = ip, ok = tonumber(ok), b = tonumber(both), n = tonumber(cnt) }
end
local function vpn_put(st)
    setvar("dnsa_vpnst", table.concat({ st.proto, st.key, st.ip, st.ok, st.b, st.n }, "|"))
end

---------------------------------------------------------------- the judge
local function judge(p, raw)
    local tags = {}
    local function tag(t) tags[#tags + 1] = t end
    local n = #p
    local _, sip, dip, _, sp, dp = SCPacketTuple()
    local info = { side = "?", id = "-", q = "-", qt = "-" }
    local ttl = ip_ttl(raw)
    local st = vpn_get()

    -- this packet is not DNS: label it with the flow's protocol, keep the flow state,
    -- and confirm when the other side answers in the same protocol
    local function nondns(label)
        if not st then
            st = { proto = label, key = vpn_key(label, p), ip = sip, ok = 0, b = 0, n = 0 }
        elseif label ~= st.proto then
            if not STRONG_STATE[st.proto] and label ~= "not_dns" and (st.proto == "not_dns" or STRONG_STATE[label]) then
                st.proto, st.key, st.ip, st.ok, st.b = label, vpn_key(label, p), sip, 0, 0   -- better identification
            else
                label = st.proto
            end
        end
        st.n = st.n + 1
        if sip ~= st.ip then st.b = 1 end
        if st.ok == 0 then
            if st.proto == "not_dns" then
                if st.b == 1 and st.n >= UNKNOWN_MIN then st.ok = 1; info.vpn_new = true end
            elseif sip ~= st.ip and vpn_confirm(st, p) then
                st.ok = 1; info.vpn_new = true
            end
        end
        vpn_put(st)
        info.vpn = st
        info.side = (DNS_PORT[dp] and not DNS_PORT[sp]) and "q" or ((DNS_PORT[sp] and not DNS_PORT[dp]) and "r" or "?")
        tag(label)
        return tags, info, ttl
    end

    -- 0. a flow already identified as a VPN: packets that still fit the protocol
    if st and STRONG_STATE[st.proto] and vpn_cont(st, p) then return nondns(st.proto) end

    -- 1. strong non-DNS fingerprints
    local fp = fp_strong(p)
    if fp then return nondns(fp) end
    if n < 12 then
        local w = fp_weak(p)
        if w then return nondns(w) end
        if st then return nondns("not_dns") end
        tag("short_packet")
        return tags, info, ttl
    end

    -- 2. header
    local id, flags = u16(p, 1), u16(p, 3)
    local qd, an, ns, ar = u16(p, 5), u16(p, 7), u16(p, 9), u16(p, 11)
    local qr = floor(flags / 32768)
    local opcode = floor(flags / 2048) % 16
    local aa, tc, ra = floor(flags / 1024) % 2, floor(flags / 512) % 2, floor(flags / 128) % 2
    local z, rcode = floor(flags / 64) % 2, flags % 16
    local side
    if DNS_PORT[dp] and not DNS_PORT[sp] then side = "q" elseif DNS_PORT[sp] and not DNS_PORT[dp] then side = "r"
    else side = (qr == 1) and "r" or "q" end
    info.side, info.id = side, id

    -- 3. sections
    local pos, err = 13, nil
    local questions = {}
    for i = 1, math.min(qd, 16) do
        local name, np, e, bin, comp = read_name(p, pos)
        if e then err = e break end
        if np + 3 > n then err = "name_truncated" break end
        questions[#questions + 1] = { name = name, qtype = u16(p, np), qclass = u16(p, np + 2), bin = bin, comp = comp }
        pos = np + 4
    end
    local ans_start, ans_end = pos, pos
    local rrs = {}
    if not err then
        local total = math.min(an + ns + ar, 512)
        for i = 1, total do
            local rr, e, np = read_rr(p, pos)
            if not rr then err = e break end
            rr.section = (i <= an) and "an" or ((i <= an + ns) and "ns" or "ar")
            rrs[#rrs + 1] = rr
            pos = np
            if i == an then ans_end = pos end
        end
        if an == 0 then ans_end = ans_start end
    end

    -- 4. not DNS at all? (fails to parse and the header makes no sense)
    if err then
        local plausible = qd <= 4 and an <= 200 and ns <= 200 and ar <= 50 and opcode <= 6
        if not plausible then return nondns(fp_weak(p) or "not_dns") end
        tag(err)
    end
    local q1 = questions[1]
    if q1 then info.q, info.qt = q1.name, q1.qtype end
    local lname = q1 and string.lower(q1.name) or ""
    local trailing = (not err) and (n - pos + 1) or 0

    -- EDNS
    local edns_size, opt_count = 0, 0
    for _, rr in ipairs(rrs) do
        if rr.type == 41 then
            opt_count = opt_count + 1
            edns_size = rr.class
            if rr.class < 512 then tag("edns_small") end
            if floor(rr.ttl / 65536) % 256 ~= 0 then tag("edns_version") end
            if side == "q" and rr.rdlen > 300 then tag("large_edns_data") end
            local o, oend = rr.rpos, rr.rpos + rr.rdlen
            while o + 3 < oend do
                local code, olen = u16(p, o), u16(p, o + 2)
                if not code or not olen or o + 4 + olen > oend then break end
                if code == 12 then
                    local pad = ssub(p, o + 4, o + 3 + olen)
                    if string.find(pad, "[^%z]") then tag("nonzero_padding") end
                    if olen > 468 then tag("large_padding") end
                elseif not KNOWN_OPT[code] and not (code >= 65001 and code <= 65534) then
                    tag("edns_unknown_option")
                end
                o = o + 4 + olen
            end
        end
    end
    if opt_count > 1 then tag("edns_multi") end

    if side == "q" then
        -------------------------------------------------- query checks
        if qr == 1 then tag("answer_to_port53") end  -- an answer aimed at a DNS server (reflection / spoofing)
        if opcode ~= 0 and opcode ~= 4 and opcode ~= 5 then tag("odd_opcode") end
        if opcode == 0 and qr == 0 then
            if qd == 0 then tag("qd_zero") elseif qd > 1 then tag("qd_count") end
            if an > 0 or ns > 0 then tag("records_in_query") end
            if ar > 2 then tag("many_additional") end
            if aa == 1 then tag("aa_in_query") end
            if tc == 1 then tag("tc_in_query") end
            if ra == 1 then tag("ra_in_query") end
            if rcode ~= 0 then tag("rcode_in_query") end
        end
        if z == 1 then tag("z_flag") end
        if id == 0 then tag("txid_zero") end
        for _, q in ipairs(questions) do
            if q.bin then tag("binary_label") end
            if q.comp then tag("compressed_query") end
            if q.qclass == 3 then
                tag(CHAOS_NAMES[string.lower(q.name)] and "server_fingerprint" or "chaos_query")
            elseif q.qclass ~= 1 and q.qclass ~= 255 then tag("odd_class") end
            if q.qtype == 255 then tag("any_query") end
            if q.qtype == 252 or q.qtype == 251 then tag("axfr_over_udp") end
            if q.qtype == 0 then tag("qtype_zero") end
        end
        if trailing >= 8 then tag("trailing_data_large") elseif trailing > 0 then tag("trailing_data") end
        if n > 512 then tag("very_large_query") elseif n > 300 then tag("large_query") end

        -- reverse lookup sweep by this client
        if q1 and q1.qtype == 12 and (string.find(lname, "%.in%-addr%.arpa$") or string.find(lname, "%.ip6%.arpa$")) then
            local e = windowed(ptr_seen, sip, "ptr")
            if not e.set[lname] then e.set[lname] = true; e.n = e.n + 1 end
            if e.n >= SWEEP_PTR and not e.done then e.done = true; tag("reverse_sweep") end
        end

        -- remember the query for the answer side
        if q1 and not err then
            local entry = table.concat({ id, hash(q1.name), hash(lname), q1.qtype, edns_size, n }, ",")
            setvar("dnsa_q", push_list(getv("dnsa_q"), entry))
        end
    else
        -------------------------------------------------- response checks
        if qr == 0 then tag("not_a_response") end
        if z == 1 then tag("z_flag") end
        if opcode == 0 and (rcode == 0 or rcode == 3) and qd ~= 1 and not err then tag("response_qd_count") end
        if an + ns + ar > 100 then tag("many_records") end
        if n > 4096 then tag("very_large_response") elseif n > 1472 then tag("fragmented_response")
        elseif n > 1232 then tag("large_response") end

        local srv = servers[sip]
        if not srv then srv = { solicited = 0, ttls = {}, nttl = 0 }; servers[sip] = srv; n_srv = n_srv + 1 end

        local queries = parse_list(getv("dnsa_q"))
        if #queries == 0 then
            -- nothing was asked on this flow
            if srv.solicited >= SOLICITED_MIN then tag("unsolicited_response") end
            local v = windowed(victims, dip, "vic")
            if not v.set[sip] then v.set[sip] = true; v.n = v.n + 1 end
            if v.n >= REFLECT_SERVERS and not v.done then v.done = true; tag("reflection_victim") end
        else
            local match_q = nil
            for _, q in ipairs(queries) do if q[1] == id then match_q = q end end
            if not match_q then
                tag("id_mismatch")
            else
                srv.solicited = srv.solicited + 1
                if q1 then
                    if hash(lname) ~= match_q[3] or q1.qtype ~= match_q[4] then tag("question_mismatch")
                    elseif hash(q1.name) ~= match_q[2] then tag("case_mismatch") end
                end
                if match_q[5] == 0 and n > 512 then tag("oversize_no_edns")
                elseif match_q[5] > 0 and n > match_q[5] then tag("exceeds_edns_size") end
                -- amplification: ANY answers, or very large answers to small queries
                -- (large DNSSEC answers to normal queries are expected and not counted)
                if match_q[6] > 0 and ((match_q[4] == 255 and n >= 1000 and n / match_q[6] >= 20)
                                       or (n >= 2000 and n / match_q[6] >= 30)) then tag("amplification") end
            end
        end

        -- two answers to one query on this flow
        local ahash = hash(rcode .. ":" .. ssub(p, ans_start, ans_end - 1))
        local answered = parse_list(getv("dnsa_a"))
        for _, a in ipairs(answered) do
            if a[1] == id then
                if a[2] ~= ahash then tag("conflicting_answers")
                elseif ttl and a[3] > 0 and math.abs(a[3] - ttl) >= 3 then tag("duplicate_ttl_differs") end
            end
        end
        setvar("dnsa_a", push_list(getv("dnsa_a"), table.concat({ id, ahash, ttl or 0 }, ",")))

        -- IP TTL against this server's usual value
        if ttl then
            local top, topn = nil, 0
            for t, c in pairs(srv.ttls) do if c > topn then top, topn = t, c end end
            if srv.nttl >= TTL_SAMPLES and top and topn / srv.nttl >= TTL_SHARE and math.abs(ttl - top) >= TTL_DIFF then
                tag("ip_ttl_anomaly")
            else
                srv.ttls[ttl] = (srv.ttls[ttl] or 0) + 1
                srv.nttl = srv.nttl + 1
                if srv.nttl > 1000 then srv.ttls = {}; srv.nttl = 0 end
            end
        end

        -- NXDOMAIN burst for one client under one domain
        if rcode == 3 and q1 then
            local key = dip .. "|" .. parent_of(lname)
            local e = windowed(nx_seen, key, "nx")
            if not e.set[lname] then e.set[lname] = true; e.n = e.n + 1 end
            if e.n >= NX_BURST and not e.done then e.done = true; tag("nxdomain_burst") end
        end
    end
    return tags, info, ttl
end

---------------------------------------------------------------- Suricata entry points
function init(args)
    local needs = {}
    needs["payload"] = tostring(true)
    needs["packet"] = tostring(true)
    needs["flowvar"] = V
    needs["flowint"] = I
    return needs
end

local warned = false
function match(args)
    local p = args["payload"]
    local fam = { crafted = 0, malformed = 0, spoof = 0, large = 0, recon = 0, nondns = 0 }
    local cnt = { crafted = 0, malformed = 0, spoof = 0, large = 0, recon = 0, nondns = 0 }
    local vpn, score, vpn_new = 0, 0, 0
    local _, _, _, ipproto = SCPacketTuple()
    if ipproto ~= 17 then p = nil end            -- UDP only (the off-port rules also see DNS over TCP)
    if p and #p > 0 then
        local sec = SCPacketTimestamp()
        if sec then now_s = sec end
        calls = calls + 1
        if calls % 10000 == 0 then sweep() end
        if #p > MAX_PARSE then p = ssub(p, 1, MAX_PARSE) end
        local ok, tags, info, ttl = pcall(judge, p, args["packet"])
        if not ok then
            if not warned then warned = true; SCLogWarning(SCRIPT_NAME .. " error: " .. tostring(tags)) end
            tags, info = {}, { side = "?", id = "-", q = "-", qt = "-" }
        end
        for _, t in ipairs(tags) do
            local f, w = FAMILY[t], W[t] or 0
            if f then
                cnt[f] = cnt[f] + 1
                if w > fam[f] then fam[f] = w end
                if VPN_CODE[t] then vpn = VPN_CODE[t] end
            end
        end
        for f, v in pairs(fam) do
            if cnt[f] > 1 then v = math.min(100, v + 10 * (cnt[f] - 1)); fam[f] = v end
            if v > score then score = v end
        end
        local vtxt = ""
        local st = info.vpn
        if st then
            -- an unknown protocol only counts once the flow has several non-DNS packets
            if st.proto == "not_dns" and st.n < UNKNOWN_MIN then vpn = 0 end
            if info.vpn_new then vpn_new = 1 end
            vtxt = string.format(" vpn=%s/%s/%d", st.proto, st.ok == 1 and "confirmed" or "one_side", st.n)
        end
        local q = tostring(info.q)
        if #q > 100 then q = ssub(q, 1, 100) .. "..." end
        q = string.gsub(q, "[%c\"\\]", "?")
        setvar("dnsa_verdict", string.format("s=%d t=/%s/ side=%s id=%s q=%s qt=%s len=%d ttl=%s%s",
            score, table.concat(tags, "/"), info.side, tostring(info.id), q, tostring(info.qt), #p, tostring(ttl or "-"), vtxt))
        setint("dnsa_len", #p)
    end
    setint("dnsa_score", score)
    setint("dnsa_crafted", fam.crafted)
    setint("dnsa_malformed", fam.malformed)
    setint("dnsa_spoof", fam.spoof)
    setint("dnsa_large", fam.large)
    setint("dnsa_recon", fam.recon)
    setint("dnsa_nondns", fam.nondns)
    setint("dnsa_vpn", vpn)
    setint("dnsa_vpn_new", vpn_new)
    return 0
end
