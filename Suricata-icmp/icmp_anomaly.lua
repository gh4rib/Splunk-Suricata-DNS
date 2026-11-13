-- icmp_anomaly.lua  -  ICMP / ICMPv6 anomaly engine for Suricata rules (lua keyword)
-- Suricata 6.x / 7.x, LuaJIT or Lua 5.1. Writes no files and keeps no payload.
--
-- HOW IT WORKS
--   Rule 9200000 (first in icmp-anomaly.rules, noalert) runs this script on every ICMP
--   packet. It analyses the packet once and caches the verdict in the flowvar "icmp_anom".
--   The alerting rules use the small icmp_anomaly_tag.lua, which only reads that cache.
--   Rules with xbits also use this full script: if they happen to run before 9200000 they
--   do the analysis themselves, otherwise they read the cache.
--   The rule's msg carries a condition in square brackets, for example:
--       msg:"LOCAL ICMP-ANOM [ptunnel] ptunnel header";      -> match if tag present
--       msg:"LOCAL ICMP-ANOM [inner_*] protocol inside ICMP"; -> any tag starting inner_
--       msg:"LOCAL ICMP-ANOM [base64|hex] encoded data";      -> any of the tags
--       msg:"LOCAL ICMP-ANOM [score>=70] high score";         -> total score
--
-- WHAT IS KEPT
--   icmp_anom  (flowvar)  verdict of the last packet: score, tags, small facts
--                          e.g. "s=100 t=/ptunnel/reply_mismatch/inner_ssh/ tool=ptunnel
--                                tgt=192.0.2.10:22 ent=0.75 len=49 ttl=64 k=..."
--   icmp_score (flowint)  score of the last packet (0-100)
--   icmp_state (flowvar)  per-flow counters for echo sessions and a hash per outstanding
--                          request (needed to compare reply with request)
--   They live only as long as the flow and are printed in the eve alert "metadata".
--   No payload bytes are stored or written anywhere.

------------------------------------------------------------------------ settings
local ENT_HIGH     = 0.85      -- normalised entropy treated as encrypted/compressed
local ENT_MIN_LEN  = 64        -- shortest payload judged by entropy
local SCAN_MAX     = 1024      -- bytes used for entropy / text checks
local MAX_PENDING  = 16        -- outstanding echo requests remembered per flow
local VOLUME_BYTES = 1000000   -- echo payload bytes per flow before "volume"
local DEEP_EVERY   = 10        -- in echo sessions above DEEP_AFTER packets, check the
local DEEP_AFTER   = 200       -- payload content of every 10th packet only (behaviour,
                               -- reply matching and counters still see every packet)
local MAC_WINDOW   = 3600      -- seconds: same IPv6 address / router with another MAC = spoof
local MAC_MAX      = 20000     -- addresses remembered per worker thread
local PPS_BUDGET   = 5000      -- per worker thread: above this many ICMP packets in one
                               -- second (a flood) the content check is skipped for the rest
                               -- of that second; header and behaviour checks continue

-- weight of each tag; the score is the sum, capped at 100
local W = {
    -- tunnel tools and generic tunnel proof
    ptunnel = 60, hans = 60, inner_ip = 60, pingtunnel = 50, bpfdoor_magic = 60,
    shell = 50, reply_mismatch = 45, fixed_header = 25,
    -- payload content
    file_magic = 40, base64 = 30, hex = 30, high_entropy = 25, ping_pattern = 20,
    os_mismatch = 20, echo_code = 30, jumbo_echo = 10, text = 15, nonstock = 5,
    -- echo session behaviour
    size_variance = 20, seq_anomaly = 20, one_way = 20, reply_unsolicited = 15,
    volume = 25, high_rate = 10, ttl_change = 10,
    -- ICMP types / codes
    obsolete_type = 25, unassigned_type = 30, bad_code = 25, type_data = 25,
    ts_values = 20, irdp = 15, timestamp = 10, probe_echo = 5,
    -- ICMP errors
    err_forged = 40, err_noip = 40, err_oversize = 35, err_extra_data = 30,
    err_about_err = 30, err_ttl = 25, pmtu_nodf = 30, pmtu_low = 25,
    err_code_proto = 15, err_dns_tunnel = 35, redirect_offlink = 30,
    redirect_ttl = 30, redirect_gw_bogus = 30,
    -- IPv6 router messages
    router_src = 40, ra_flood_opts = 30, ra_lifetime0 = 10,
    ndp_mac_change = 40,
    readable = 0,          -- marker only: mostly printable data (used by the watch rule)
    -- ICMPv6 neighbour discovery / MLD
    ndp_hlim = 40, mld_hlim = 25, ndp_covert = 30, nodeinfo = 15,
}
local W_INNER = 25             -- inner_ssh, inner_tls, inner_http, inner_smb, inner_rdp, inner_dns

-- tags that point to a tunnel / covert channel (adds meta tag "tunnel_like" at score >= 40)
local TUNNEL = {
    ptunnel = true, hans = true, inner_ip = true, pingtunnel = true, bpfdoor_magic = true,
    shell = true, reply_mismatch = true, fixed_header = true, high_entropy = true,
    base64 = true, hex = true, file_magic = true, size_variance = true, one_way = true,
    seq_anomaly = true, type_data = true, ndp_covert = true, err_extra_data = true,
}

------------------------------------------------------------------------ helpers
local byte, sub, fmt, floor = string.byte, string.sub, string.format, math.floor
local concat, min = table.concat, math.min

local function U16(s, i)              -- big endian at 1-based index i
    local a, b = byte(s, i, i + 1)
    if not b then return nil end
    return a * 256 + b
end
local function U32(s, i)
    local a, b, c, d = byte(s, i, i + 3)
    if not d then return nil end
    return ((a * 256 + b) * 256 + c) * 256 + d
end
local function IP4(s, i)
    local a, b, c, d = byte(s, i, i + 3)
    if not d then return nil end
    return a .. "." .. b .. "." .. c .. "." .. d
end
local function IP6(s, i)              -- same text form as Suricata (0000-padded groups)
    if #s < i + 15 then return nil end
    local g = {}
    for k = 0, 7 do g[#g + 1] = fmt("%04x", U16(s, i + k * 2)) end
    return concat(g, ":")
end
local function hash(s)                 -- djb2 over the first 64 bytes + up to 96 sampled bytes
    local n = #s
    local h = 5381 + n
    local lim = n < 64 and n or 64
    for i = 1, lim do h = (h * 33 + byte(s, i)) % 4294967296 end
    if n > 64 then
        local step = math.ceil((n - 64) / 96)
        for i = 65, n, step do h = (h * 33 + byte(s, i)) % 4294967296 end
        h = (h * 33 + byte(s, n)) % 4294967296
    end
    return fmt("%x", h)
end

-- one pass over the bytes: normalised entropy (0-1), printable ratio, byte histogram
local LOG2 = math.log(2)
local function byte_stats(p)
    local n = #p
    local c, distinct, h, pr = {}, 0, 0, 0
    if n == 0 then return 0, 0, c end
    for i = 1, n do
        local b = byte(p, i)
        local v = c[b]
        if v then c[b] = v + 1 else c[b] = 1; distinct = distinct + 1 end
        if (b >= 32 and b <= 126) or b == 9 or b == 10 or b == 13 then pr = pr + 1 end
    end
    if distinct < 2 or n < 2 then return 0, pr / n, c end
    for _, v in pairs(c) do
        local q = v / n
        h = h - q * math.log(q)
    end
    return (h / LOG2) / (math.log(min(n, 256)) / LOG2), pr / n, c
end
local function entropy_norm(p)
    local e = byte_stats(p)
    return e
end

------------------------------------------------------------------------ stock ping data
local function is_windows(p)           -- Windows ping / Test-Connection: abcdefghijklmnopqrstuvw...
    for i = 1, #p do
        if byte(p, i) ~= 97 + (i - 1) % 23 then return false end
    end
    return true
end
local function is_unix(p)              -- iputils / BSD / macOS: timeval, then 0x10 0x11 0x12 ...
    if #p < 24 then return false end
    for k = 16, #p - 1 do
        if byte(p, k + 1) ~= k % 256 then return false end
    end
    return true
end
local function is_fill(p, from)        -- one byte value repeated (fping, nmap, hping, tracert)
    local b = byte(p, from)
    for i = from + 1, #p do
        if byte(p, i) ~= b then return false end
    end
    return true
end
local function period_from(p, from, maxper)   -- smallest repeating period starting at from
    for per = 1, maxper do
        local ok = true
        for i = from + per, #p do
            if byte(p, i) ~= byte(p, i - per) then ok = false; break end
        end
        if ok then return per end
    end
    return nil
end

------------------------------------------------------------------------ inner packet parsing
local KNOWN_NH = { [0] = true, [1] = true, [6] = true, [17] = true, [43] = true,
                   [44] = true, [50] = true, [58] = true }

-- parse an IPv4/IPv6 header at 1-based index i of s.
-- strict = the packet must fill the rest of s exactly (a tunnelled packet);
-- not strict = it may be cut (the quoted packet inside an ICMP error)
local function parse_ip(s, i, strict)
    local v = byte(s, i)
    if not v then return nil end
    local q = {}
    if floor(v / 16) == 4 then
        local ihl = (v % 16) * 4
        if ihl < 20 or #s < i + 19 then return nil end
        q.ver, q.tl, q.ttl, q.proto = 4, U16(s, i + 2), byte(s, i + 8), byte(s, i + 9)
        local ff = byte(s, i + 6)
        q.df = floor(ff / 64) % 2 == 1
        if strict then              -- whole, unfragmented packet with a common protocol
            if q.tl ~= #s - i + 1 or byte(s, i + 7) ~= 0 or (ff ~= 0 and ff ~= 64) or q.ttl == 0 then
                return nil
            end
            if not (q.proto == 1 or q.proto == 6 or q.proto == 17 or q.proto == 47 or q.proto == 50) then
                return nil
            end
        end
        q.src, q.dst, q.l4 = IP4(s, i + 12), IP4(s, i + 16), i + ihl
    elseif floor(v / 16) == 6 then
        if #s < i + 39 then return nil end
        q.ver, q.tl, q.proto, q.ttl = 6, U16(s, i + 4) + 40, byte(s, i + 6), byte(s, i + 7)
        if strict and (q.tl ~= #s - i + 1 or not KNOWN_NH[q.proto] or q.ttl == 0) then return nil end
        q.src, q.dst, q.l4 = IP6(s, i + 8), IP6(s, i + 24), i + 40
    else
        return nil
    end
    local l4 = q.l4
    if q.proto == 6 or q.proto == 17 then
        q.sport, q.dport = U16(s, l4), U16(s, l4 + 2)
        if q.proto == 17 then
            q.app = l4 + 8
        else
            local off = byte(s, l4 + 12)
            q.app = off and (l4 + floor(off / 16) * 4) or nil
        end
    elseif q.proto == 1 or q.proto == 58 then
        q.icmp_type = byte(s, l4)
        q.app = l4 + 8
    end
    return q
end

local function dns_qname(s, i)          -- i = 1-based start of the DNS header
    local labels, pos, longest = {}, i + 12, 0
    for _ = 1, 64 do
        local l = byte(s, pos)
        if not l or l == 0 or l >= 64 then break end
        local lab = sub(s, pos + 1, pos + l)
        labels[#labels + 1] = lab
        if #lab > longest then longest = #lab end
        if #lab < l then break end
        pos = pos + 1 + l
    end
    if #labels == 0 then return nil end
    return labels, longest
end

------------------------------------------------------------------------ content fingerprints
local PORT_PROTO = { [22] = "ssh", [443] = "tls", [8443] = "tls", [853] = "tls",
                     [80] = "http", [8080] = "http", [3128] = "http", [445] = "smb",
                     [139] = "smb", [3389] = "rdp", [53] = "dns", [5353] = "dns" }

local function proto_at(s, i)           -- application protocol starting at index i
    if not i or i > #s then return nil end
    local h = sub(s, i, i + 7)
    if h:sub(1, 4) == "SSH-" then return "ssh" end
    local a, b, c, d, e, f = byte(s, i, i + 5)
    if a == 0x16 and b == 3 and c and c <= 4 and (f == 1 or f == 2) then return "tls" end
    if a == 0x17 and b == 3 and c == 3 then return "tls" end
    if h:find("^GET ") or h:find("^POST ") or h:find("^HEAD ") or h:find("^PUT ")
       or h:find("^CONNECT ") or h:find("^HTTP/1%.") then return "http" end
    local smb = sub(s, i + 4, i + 7)
    if smb == "\255SMB" or smb == "\254SMB" or h:sub(1, 4) == "\255SMB" or h:sub(1, 4) == "\254SMB" then
        return "smb"
    end
    if a == 3 and b == 0 and (f == 0xe0 or f == 0xd0 or f == 0xf0) then return "rdp" end
    return nil
end

local MAGIC = {
    { "\127ELF", "elf" }, { "PK\3\4", "zip" }, { "\31\139\8", "gzip" }, { "%PDF-", "pdf" },
    { "Rar!\26\7", "rar" }, { "7z\188\175\39\28", "7z" }, { "\208\207\17\224\161\177\26\225", "ole" },
    { "SQLite format 3", "sqlite" }, { "-----BEGIN", "pem" }, { "\40\181\47\253", "zstd" },
    { "\253\55zXZ\0", "xz" }, { "BZh", "bzip2" },
}
local function file_at(s, i)
    if not i or i > #s then return nil end
    if sub(s, i, i + 1) == "MZ" then
        local win = sub(s, i, i + 400)
        if win:find("This program", 1, true) or win:find("PE\0\0", 1, true) then return "exe" end
    end
    for _, m in ipairs(MAGIC) do
        if sub(s, i, i + #m[1] - 1) == m[1] then
            if m[2] ~= "bzip2" or (byte(s, i + 3) or 0) >= 0x31 and (byte(s, i + 3) or 0) <= 0x39 then
                return m[2]
            end
        end
    end
    return nil
end

-- shell / command output: a cheap plain-text trigger, then the exact pattern
local SHELL = {
    { "Microsoft Windows [Version" }, { "Volume Serial Number" }, { "root:x:0:0:" },
    { ":\\", "%u:\\[^\r\n]->" }, { "PS ", "PS %u:\\" }, { "Directory of ", "Directory of %u:\\" },
    { "authority\\" }, { "AUTHORITY\\" }, { "uid=", "uid=%d+%(" }, { "/bin/", "/bin/%a*sh" },
    { "root@", "root@[%w%.%-]+:" }, { "ystem32", "[Ww]indows\\[Ss]ystem32" },
}
local function looks_shell(s)
    for _, e in ipairs(SHELL) do
        if s:find(e[1], 1, true) and (not e[2] or s:find(e[2])) then return true end
    end
    return false
end

------------------------------------------------------------------------ locating the ICMP header
-- Finds the IP header that carries this ICMP message in the raw packet (works behind
-- VLAN, GRE, ERSPAN, IP-in-IP and IPv6 extension headers).
-- Returns: h = 1-based index of the ICMP type byte, ttl = TTL / hop limit,
--          data = the ICMP message after its 8-byte header (Suricata's own payload
--          leaves out the options of NDP messages, so the engine uses this instead).
local EXT6 = { [0] = true, [43] = true, [60] = true, [44] = true, [51] = true }
local function locate(pk, ipver, itype, icode)
    for o = 1, min(#pk - 27, 300) do
        local b = byte(pk, o)
        if ipver == 4 and b >= 0x45 and b <= 0x4f and byte(pk, o + 9) == 1 then
            local ihl = (b % 16) * 4
            local tl = U16(pk, o + 2)
            local h = o + ihl
            if tl >= ihl + 8 and o + tl - 1 <= #pk and byte(pk, h) == itype and byte(pk, h + 1) == icode then
                return h, byte(pk, o + 8), sub(pk, h + 8, o + tl - 1)
            end
        elseif ipver == 6 and floor(b / 16) == 6 then
            local plen = U16(pk, o + 4)
            local last = o + 39 + plen
            if plen and plen >= 8 and last <= #pk then
                local nh, pos = byte(pk, o + 6), o + 40
                for _ = 1, 6 do
                    if not EXT6[nh] or pos + 1 > last then break end
                    local len
                    if nh == 44 then len = 8
                    elseif nh == 51 then len = (byte(pk, pos + 1) + 2) * 4
                    else len = (byte(pk, pos + 1) + 1) * 8 end
                    nh, pos = byte(pk, pos), pos + len
                end
                if nh == 58 and pos + 7 <= last and byte(pk, pos) == itype and byte(pk, pos + 1) == icode then
                    return pos, byte(pk, o + 7), sub(pk, pos + 8, last)
                end
            end
        end
    end
    return nil, nil, nil
end

------------------------------------------------------------------------ per-flow echo state
local function load_state(s)
    local st, pend = {}, {}
    if s and s ~= "" then
        local a, b = s:match("^([^|]*)|?(.*)$")
        for k, v in a:gmatch("(%w+)=([^,]*)") do st[k] = tonumber(v) or v end
        for k, v in b:gmatch("([%d:]+)=(%x+);") do pend[#pend + 1] = { k, v } end
    end
    for _, k in ipairs({ "rq", "rp", "mm", "um", "sv", "sg", "sb", "fast", "tc", "by", "hn" }) do
        st[k] = st[k] or 0
    end
    st.sz = st.sz or "."
    return st, pend
end

local STATE_KEYS = { "rq", "rp", "mm", "um", "sv", "sz", "li", "ls", "sg", "sb", "lt", "fast",
                     "tq", "tp", "tc", "by", "hd", "th", "hn" }
local function save_state(st, pend)
    local a = {}
    for _, k in ipairs(STATE_KEYS) do
        local v = st[k]
        if v ~= nil then
            if type(v) == "number" and v ~= floor(v) then v = fmt("%.3f", v) end
            a[#a + 1] = k .. "=" .. tostring(v)
        end
    end
    local b = {}
    for i = 1, #pend do b[#b + 1] = pend[i][1] .. "=" .. pend[i][2] .. ";" end
    return concat(a, ",") .. "|" .. concat(b)
end

------------------------------------------------------------------------ analysis
local OVER_BUDGET, budget_sec, budget_n = false, 0, 0
local NDP_MAC, NDP_N = {}, 0           -- IPv6 address -> { mac, last seen }  (per worker)
local V4_CODES = { [0] = 0, [3] = 15, [4] = 0, [5] = 3, [8] = 0, [10] = 0, [11] = 1, [12] = 2,
                   [13] = 0, [14] = 0, [15] = 0, [16] = 0, [17] = 0, [18] = 0, [42] = 0, [43] = 4 }
local V4_OBSOLETE = { [4] = true, [6] = true, [15] = true, [16] = true, [17] = true, [18] = true }
for t = 30, 40 do V4_OBSOLETE[t] = true end   -- traceroute, IPv6 where-are-you, photuris ...
local V4_ERR = { [3] = true, [4] = true, [5] = true, [11] = true, [12] = true }
local REDIRECT_TTL = { [255] = true, [128] = true, [64] = true, [60] = true, [32] = true }

local function v4_unassigned(t)
    return t == 1 or t == 2 or t == 7 or (t >= 19 and t <= 29) or t == 41 or t >= 44
end
local function v6_unassigned(t)        -- also private-use / reserved (100,101,127,200,201,255)
    return not ((t >= 1 and t <= 4) or (t >= 128 and t <= 155))
end

local function analyse(pk, ipver, src, dst, itype, icode, now, st, pend)
    local tags, info = {}, {}
    local function tag(t) tags[t] = true end
    local v6 = (ipver == 6)
    local h, ttl, pl = locate(pk, ipver, itype, icode)
    local id, seq = 0, 0
    if h then id, seq = U16(pk, h + 4) or 0, U16(pk, h + 6) or 0 end
    pl = pl or ""
    if ttl then info.ttl = ttl end
    local n = #pl
    info.len = n

    local is_req = (not v6 and itype == 8) or (v6 and itype == 128)
    local is_rep = (not v6 and itype == 0) or (v6 and itype == 129)

    ---------------------------------------------------------------- echo
    if is_req or is_rep then
        if icode ~= 0 then tag("echo_code") end
        local stock, nonstock = false, false
        if n > 0 then
            local scan = sub(pl, 1, SCAN_MAX)
            local win = is_windows(pl)
            local unx = (not win) and is_unix(pl)
            if win or unx or n == 8 or n == 16 or is_fill(pl, 1)      -- 8/16 = bare timeval
               or (n >= 24 and is_fill(pl, 17))                      -- timestamp + fill
               or (n >= 16 and period_from(pl, 1, 4)) then           -- device pattern (0xABCD)
                stock = true
                if is_req and ttl then
                    if win and ttl <= 64 then tag("os_mismatch") end
                    if unx and ttl > 64 and ttl <= 128 then tag("os_mismatch") end
                end
            elseif OVER_BUDGET or (st and (st.rq + st.rp) > DEEP_AFTER and (st.rq + st.rp) % DEEP_EVERY ~= 0) then
                nonstock = true                  -- busy session: skip deep content check
                tag("nonstock")
            else
                nonstock = true
                tag("nonstock")
                local ent, pr, hist = byte_stats(scan)
                info.ent = fmt("%.2f", ent)
                -- mostly printable: worth logging in a watched session (no score)
                if pr >= 0.6 then tag("readable") end
                local data_at                                    -- where tunnelled data starts
                local first = U32(pl, 1)
                if (first == 0xD5200880 or first == 0xDEADC0DE) and n >= 28 then
                    tag("ptunnel")
                    info.tool = (first == 0xD5200880) and "ptunnel" or "ptunnel-ng"
                    local port = U32(pl, 9)
                    if port and port <= 65535 then info.tgt = IP4(pl, 5) .. ":" .. port end
                    data_at = 29
                elseif (sub(pl, 1, 4) == "hanc" or sub(pl, 1, 4) == "hans") and n >= 5
                       and byte(pl, 5) >= 1 and byte(pl, 5) <= 9 then
                    tag("hans"); info.tool = "hans"
                    data_at = 6
                    if byte(pl, 5) == 7 then
                        local q = parse_ip(pl, 6, true)
                        if q then
                            info.tgt = q.dst .. ":" .. (q.dport or q.proto)
                            local pp = proto_at(pl, q.app) or PORT_PROTO[q.dport or -1]
                            if pp then tag("inner_" .. pp) end
                            data_at = q.app
                        end
                    end
                elseif is_req and U16(pl, 1) == 0x7255 then
                    tag("bpfdoor_magic"); info.tool = "bpfdoor"
                end
                if not info.tool then
                    local q = parse_ip(pl, 1, true)
                    if q then
                        tag("inner_ip"); info.tool = "raw-ip"
                        info.tgt = q.dst .. ":" .. (q.dport or q.proto)
                        local pp = proto_at(pl, q.app) or PORT_PROTO[q.dport or -1]
                        if pp then tag("inner_" .. pp) end
                        if q.dport == 53 and q.app then
                            local labels, longest = dns_qname(pl, q.app)
                            if labels and longest >= 30 then tag("err_dns_tunnel") end
                        end
                        data_at = q.app
                    end
                end
                local maybe_uuid = (hist[45] or 0) >= 4                         -- '-'
                local maybe_ipp = (hist[58] or 0) >= 1 and (hist[46] or 0) >= 3  -- ':' '.'
                if not info.tool and pr < 0.85 and (maybe_uuid or maybe_ipp) then
                    if (maybe_uuid and scan:find("%x%x%x%x%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%-%x%x%x%x%x%x%x%x%x%x%x%x"))
                       or (maybe_ipp and scan:find("%d+%.%d+%.%d+%.%d+:%d+")) then
                        tag("pingtunnel"); info.tool = "pingtunnel"
                        info.tgt = scan:match("(%d+%.%d+%.%d+%.%d+:%d+)")
                    end
                end
                -- what is carried
                local pp = proto_at(pl, data_at or 1)
                if pp then tag("inner_" .. pp) end
                local fk = file_at(pl, data_at or 1) or (data_at and file_at(pl, 1))
                if fk then tag("file_magic"); info.file = fk end
                if pr >= 0.5 and looks_shell(scan) then tag("shell"); info.tool = info.tool or "shell" end
                -- "ping -p": timeval then a short repeating pattern
                if n >= 40 and period_from(pl, 17, 16) then tag("ping_pattern") end
                if pr >= 0.85 then
                    local body = scan:gsub("%s", "")
                    if #body >= 32 and #body % 2 == 0 and not body:find("[^%x]") then
                        tag("hex")
                    elseif #body >= 32 and not body:find("[^%w%+/=_%-]") and body:find("%d")
                           and body:find("%u") and body:find("%l") then
                        tag("base64")
                    elseif not tags.shell and not tags.ping_pattern then
                        tag("text")
                    end
                elseif n >= ENT_MIN_LEN and ent >= ENT_HIGH then
                    tag("high_entropy")
                end
                if not v6 and n > 1472 then tag("jumbo_echo") end
            end
        end

        -- per-flow behaviour
        if st then
            if is_req then
                st.rq = st.rq + 1
                if not st.sz:find("." .. n .. ".", 1, true) and st.sv < 99 then
                    st.sv = st.sv + 1
                    if #st.sz < 60 then st.sz = st.sz .. n .. "." end
                end
                if st.li == id and st.ls then
                    local d = (seq - st.ls) % 65536
                    if (d >= 1 and d <= 5) or (d % 256 == 0 and d >= 256 and d <= 1280) then
                        st.sg = st.sg + 1
                    else
                        st.sb = st.sb + 1
                    end
                end
                st.li, st.ls = id, seq
                if st.lt and now and now - st.lt < 0.1 then st.fast = st.fast + 1 end
                st.lt = now
                if ttl then
                    if st.tq and math.abs(ttl - st.tq) > 2 then st.tc = st.tc + 1 end
                    st.tq = st.tq or ttl
                end
                local k = id .. ":" .. seq
                for i = #pend, 1, -1 do if pend[i][1] == k then table.remove(pend, i) end end
                pend[#pend + 1] = { k, hash(pl) }
                while #pend > MAX_PENDING do table.remove(pend, 1) end
            else
                st.rp = st.rp + 1
                if ttl then
                    if st.tp and math.abs(ttl - st.tp) > 2 then st.tc = st.tc + 1 end
                    st.tp = st.tp or ttl
                end
                local k, found = id .. ":" .. seq, false
                for i = 1, #pend do
                    if pend[i][1] == k then
                        found = true
                        if pend[i][2] ~= hash(pl) then st.mm = st.mm + 1; tag("reply_mismatch") end
                        table.remove(pend, i)
                        break
                    end
                end
                if not found and st.rq == 0 then st.um = st.um + 1 end
            end
            st.by = st.by + n
            if nonstock and n >= 8 then
                local h4, tail = "x" .. hash(sub(pl, 1, 4)), "x" .. hash(sub(pl, 5, 64))
                if h4 == st.hd then
                    if tail ~= st.th then st.hn = st.hn + 1 end
                elseif st.hn < 3 then
                    st.hd, st.hn = h4, 1
                end
                st.th = tail
            end
            if st.sv >= 4 and st.rq >= 8 then tag("size_variance") end
            if st.sb >= 5 and st.sb >= 0.3 * (st.sb + st.sg) then tag("seq_anomaly") end
            if st.rq >= 50 and st.rp == 0 and st.by / st.rq > 100 then tag("one_way") end
            if st.um >= 3 then tag("reply_unsolicited") end
            if st.by > VOLUME_BYTES then tag("volume") end
            if st.fast >= 20 then tag("high_rate") end
            if st.tc >= 3 then tag("ttl_change") end
            if st.hn >= 10 then tag("fixed_header") end
            info.rq, info.rp, info.mm, info.sv, info.by = st.rq, st.rp, st.mm, st.sv, st.by
        end

    ---------------------------------------------------------------- ICMPv4 / ICMPv6 errors
    elseif (not v6 and V4_ERR[itype]) or (v6 and itype >= 1 and itype <= 4) then
        if not v6 and itype == 4 then tag("obsolete_type") end          -- source quench
        local q = parse_ip(pl, 1, false)
        if not q or q.ver ~= ipver then
            tag("err_noip")
        else
            info.q = (q.proto == 6 and "tcp" or q.proto == 17 and "udp" or
                      (q.proto == 1 or q.proto == 58) and "icmp" or tostring(q.proto)) ..
                     ":" .. (q.dport or q.icmp_type or "-")
            if q.src ~= dst then tag("err_forged") end
            if (not v6 and n > 548) or (v6 and n > 1232) then tag("err_oversize") end
            if not v6 then
                local L = h and byte(pk, h + 5) or 0
                if L == 0 and q.tl and n > q.tl then tag("err_extra_data") end
                if L ~= 0 and n >= L * 4 + 4 and floor((byte(pl, L * 4 + 1) or 0) / 16) ~= 2 then
                    tag("err_extra_data")                          -- RFC 4884 header must be v2
                end
            end
            if (q.proto == 1 and q.icmp_type and V4_ERR[q.icmp_type]) or
               (q.proto == 58 and q.icmp_type and q.icmp_type < 128) then
                tag("err_about_err")
            end
            if ((not v6 and itype == 11) or (v6 and itype == 3)) and icode == 0 and q.ttl > 1 then
                tag("err_ttl")
            end
            if not v6 and itype == 3 and icode == 4 then
                local mtu = h and U16(pk, h + 6) or 0
                if not q.df then tag("pmtu_nodf") end
                if mtu > 0 and mtu < 576 then tag("pmtu_low") end
                info.mtu = mtu
            end
            if v6 and itype == 2 then
                local mtu = h and U32(pk, h + 4) or 0
                if mtu < 1280 then tag("pmtu_low") end
                info.mtu = mtu
            end
            if (not v6 and itype == 3 and icode == 3 and q.proto == 6)
               or (not v6 and itype == 3 and icode == 2 and (q.proto == 6 or q.proto == 17 or q.proto == 1))
               or (v6 and itype == 1 and icode == 4 and q.proto == 6) then
                tag("err_code_proto")
            end
            if q.proto == 17 and (q.dport == 53 or q.dport == 5353) and q.app then
                local labels, longest = dns_qname(pl, q.app)
                if labels then
                    if longest >= 30 or (#labels >= 4 and longest >= 20) then tag("err_dns_tunnel") end
                    if #labels >= 2 then
                        info.dom = (labels[#labels - 1] .. "." .. labels[#labels]):gsub("[^%w%.%-]", "?")
                    end
                end
            end
            if not v6 and itype == 5 and h then
                local gw = IP4(pk, h + 4)
                info.gw = gw
                local g1, g2 = gw:match("^(%d+)%.(%d+)%.")
                local d1, d2 = dst:match("^(%d+)%.(%d+)%.")
                if g1 ~= d1 or g2 ~= d2 then tag("redirect_offlink") end
                -- the new gateway must be a normal unicast host other than the receiver
                local a = tonumber(g1) or 0
                if gw == "0.0.0.0" or gw == "255.255.255.255" or a == 127 or a >= 224
                   or gw == dst then
                    tag("redirect_gw_bogus")
                end
                -- only the first-hop router may send a redirect, so its TTL is still the
                -- sender's initial value; anything else crossed a router (spoofed remotely)
                if ttl and not REDIRECT_TTL[ttl] then tag("redirect_ttl") end
            end
        end
        if not v6 and V4_CODES[itype] and icode > V4_CODES[itype] then tag("bad_code") end

    ---------------------------------------------------------------- other ICMPv4 types
    elseif not v6 then
        if V4_OBSOLETE[itype] then tag("obsolete_type") end
        if v4_unassigned(itype) then tag("unassigned_type") end
        if itype == 9 or itype == 10 then tag("irdp") end
        if itype == 42 or itype == 43 then tag("probe_echo") end
        if V4_CODES[itype] and icode > V4_CODES[itype] then tag("bad_code") end
        if itype == 9 and icode ~= 0 and icode ~= 16 then tag("bad_code") end
        if itype == 13 or itype == 14 then
            tag("timestamp")
            if n > 12 then tag("type_data") end
            for o = 1, 9, 4 do
                local t = U32(pl, o)
                if t and t < 2147483648 and t >= 86400000 then tag("ts_values") end
            end
        end
        if (itype == 17 or itype == 18) and n > 4 then tag("type_data") end
        if (itype == 15 or itype == 16 or itype == 10) and n > 0 then tag("type_data") end
        if n > 0 and not tags.timestamp and entropy_norm(sub(pl, 1, SCAN_MAX)) >= ENT_HIGH
           and n >= ENT_MIN_LEN then
            tag("high_entropy")
        end

    ---------------------------------------------------------------- other ICMPv6 types
    else
        if v6_unassigned(itype) then tag("unassigned_type") end
        if (itype == 130 or itype == 131 or itype == 132 or itype == 143) and ttl and ttl ~= 1 then
            tag("mld_hlim")
        end
        if itype >= 133 and itype <= 137 then
            if ttl and ttl ~= 255 then tag("ndp_hlim") end
            -- RFC 4861: router advertisements and redirects come from a link-local address
            if (itype == 134 or itype == 137) and not src:find("^fe[89ab]") then
                tag("router_src")
            end
            if itype == 134 then
                local life = h and U16(pk, h + 6) or nil
                if life == 0 then tag("ra_lifetime0") end
                -- options start after reachable time + retrans timer (8 bytes)
                local o, nopt, npfx = 9, 0, 0
                while o + 1 <= n do
                    local ot, ol = byte(pl, o), byte(pl, o + 1)
                    if ol == 0 then tag("ndp_covert"); break end
                    nopt = nopt + 1
                    if ot == 3 then
                        npfx = npfx + 1
                        if npfx == 1 and o + 31 <= n then
                            info.pfx = (IP6(pl, o + 16) or "?") .. "/" .. byte(pl, o + 2)
                        end
                    elseif ot == 25 and not info.dns6 and o + 23 <= n then
                        info.dns6 = IP6(pl, o + 8)          -- RDNSS: DNS server pushed by RA
                    end
                    o = o + ol * 8
                end
                if npfx > 8 or nopt > 24 then tag("ra_flood_opts") end
                info.life = life
            end
            if itype ~= 134 and icode ~= 0 then tag("bad_code") end
            -- RS / NS / NA carry only a few small options; anything else is data
            local start, maxlen, allowed
            if itype == 133 then start, maxlen, allowed = 1, 32, { [1] = true } end
            if itype == 135 then start, maxlen, allowed = 17, 48, { [1] = true, [14] = true } end
            if itype == 136 then start, maxlen, allowed = 17, 48, { [2] = true } end
            if start then
                if n > maxlen then tag("ndp_covert") end
                local o = start
                while o + 1 <= n do
                    local ot, ol = byte(pl, o), byte(pl, o + 1)
                    if ol == 0 or not allowed[ot] then tag("ndp_covert"); break end
                    o = o + ol * 8
                end
            end
        end
        if itype >= 133 and itype <= 137 then
            -- link-layer address the message announces (option 1 = source, 2 = target)
            local o = (itype == 133 and 1) or (itype == 134 and 9) or
                      ((itype == 135 or itype == 136) and 17) or 33
            while o + 7 <= n do
                local ot, ol = byte(pl, o), byte(pl, o + 1)
                if not ol or ol == 0 then break end
                if (ot == 1 or ot == 2) and ol == 1 then
                    info.mac = fmt("%02x:%02x:%02x:%02x:%02x:%02x", byte(pl, o + 2, o + 7))
                    break
                end
                o = o + ol * 8
            end
            -- the same IPv6 address (NA target) or router (RA source) now with another MAC:
            -- NDP spoofing / a rogue router impersonating the real one
            if info.mac and (itype == 134 or itype == 136) and now then
                local who = (itype == 136) and IP6(pl, 1) or src
                if who then
                    local prev = NDP_MAC[who]
                    if prev and prev[1] ~= info.mac and now - prev[2] < MAC_WINDOW then
                        tag("ndp_mac_change"); info.oldmac = prev[1]
                    end
                    if not prev then
                        NDP_N = NDP_N + 1
                        if NDP_N > MAC_MAX then NDP_MAC, NDP_N = {}, 1 end
                    end
                    NDP_MAC[who] = { info.mac, now }
                    if itype == 136 then info.target = who end
                end
            end
        end
        if itype == 139 or itype == 140 then tag("nodeinfo") end
    end

    ---------------------------------------------------------------- score + verdict
    local list, score, tunnel = {}, 0, false
    for t in pairs(tags) do
        list[#list + 1] = t
        score = score + (W[t] or (t:sub(1, 6) == "inner_" and W_INNER) or 0)
        if TUNNEL[t] or t:sub(1, 6) == "inner_" then tunnel = true end
    end
    if score > 100 then score = 100 end
    -- the weakest tag alone is not worth a score
    if score <= 5 then score = 0 end
    if tunnel and score >= 40 then list[#list + 1] = "tunnel_like" end
    table.sort(list, function(a, b)
        local wa = W[a] or W_INNER
        local wb = W[b] or W_INNER
        if wa == wb then return a < b end
        return wa > wb
    end)
    local parts = { "s=" .. score, "t=/" .. concat(list, "/") .. (#list > 0 and "/" or "") }
    for _, k in ipairs({ "tool", "tgt", "file", "q", "dom", "mtu", "gw", "pfx", "dns6", "life",
                         "mac", "oldmac", "target",
                         "ent", "len", "ttl",
                         "rq", "rp", "mm", "sv", "by" }) do
        if info[k] ~= nil then parts[#parts + 1] = k .. "=" .. tostring(info[k]) end
    end
    return concat(parts, " "), score
end

------------------------------------------------------------------------ rule condition
local COND
local function rule_condition()
    if COND then return COND end
    local ok, msg = pcall(SCRuleMsg)
    local c = ok and msg and msg:match("%[([^%]]+)%]") or nil
    COND = { alts = {} }
    if c then
        local sc = c:match("^score>=(%d+)$")
        if sc then
            COND.score = tonumber(sc)
        else
            for alt in c:gmatch("[^|]+") do
                if alt:sub(-1) == "*" then
                    COND.alts[#COND.alts + 1] = "/" .. alt:sub(1, -2)
                else
                    COND.alts[#COND.alts + 1] = "/" .. alt .. "/"
                end
            end
        end
    end
    return COND
end

local function verdict_matches(v)
    local c = rule_condition()
    if c.score then
        local s = tonumber(v:match("^s=(%d+)") or "0")
        return s >= c.score
    end
    local t = v:match(" t=(%S+)") or ""
    for _, a in ipairs(c.alts) do
        if t:find(a, 1, true) then return true end
    end
    return false
end

------------------------------------------------------------------------ suricata entry points
function init(args)
    local needs = {}
    needs["packet"]  = tostring(true)      -- raw packet only: also runs on messages that
                                            -- Suricata decodes with an empty payload
    needs["flowvar"] = { "icmp_anom", "icmp_state" }
    needs["flowint"] = { "icmp_score" }
    return needs
end

function match(args)
    local okT, ipver, src, dst, proto, itype, icode = pcall(SCPacketTuple)
    if not okT or (proto ~= 1 and proto ~= 58) then return 0 end
    local pk = args["packet"] or ""
    local okTs, sec, usec = pcall(SCPacketTimestamp)
    sec, usec = okTs and sec or 0, okTs and (usec or 0) or 0
    -- packet key: flow packet counter + timestamp (same formula in icmp_anomaly_tag.lua)
    local okF, a, _, c = pcall(SCFlowStats)
    local key = (okF and a and c) and ((a + c) .. "@" .. sec .. "." .. usec) or ("nf@" .. sec .. "." .. usec)

    -- cached verdict for this packet (another rule already analysed it)
    local okV, cur = pcall(ScFlowvarGet, 0)
    if okV and cur and #cur > #key and sub(cur, -#key) == key then
        return verdict_matches(cur) and 1 or 0
    end

    local has_flow = okV
    local st, pend
    local is_echo = (ipver == 4 and (itype == 0 or itype == 8)) or
                    (ipver == 6 and (itype == 128 or itype == 129))
    if has_flow and is_echo then
        local okS, s = pcall(ScFlowvarGet, 1)
        st, pend = load_state(okS and s or nil)
    end

    if sec ~= budget_sec then budget_sec, budget_n = sec, 0 end
    budget_n = budget_n + 1
    OVER_BUDGET = budget_n > PPS_BUDGET
    local ok, v, score = pcall(analyse, pk, ipver, src, dst, itype, icode,
                               sec + usec / 1e6, st, pend)
    if not ok then
        v, score = "s=0 t=/lua_error/ err=" .. tostring(v):gsub("%s", "_"):sub(1, 120), 0
    end
    v = v .. " k=" .. key

    if has_flow then
        pcall(ScFlowvarSet, 0, v, #v)
        pcall(ScFlowintSet, 0, score)
        if st then
            local s = save_state(st, pend)
            pcall(ScFlowvarSet, 1, s, #s)
        end
    end
    return verdict_matches(v) and 1 or 0
end
