-- dns_vpn_tcp.lua
-- VPN / proxy / tunnel detection on TCP port 53 for local-dns-anomaly.rules (rule 1000477, noalert).
--
-- Looks only at the first payload packets of each TCP connection to or from port 53 (the rule
-- limits it with dsize and stream_size, so long DNS-over-TCP sessions cost nothing) and decides
-- what the client speaks:
--
--   dns        real DNS over TCP (2-byte length + valid DNS query)      -> never alerts
--   openvpn    OpenVPN over TCP: length + hard reset v2 / v3 opcode + session id
--   pptp       PPTP Start-Control-Connection-Request (magic 0x1A2B3C4D)
--   socks      SOCKS5 greeting / SOCKS4 request (proxy on the DNS port)
--   encrypted  random-looking first packet with no DNS framing (Shadowsocks, VMess, obfs4 ...)
--   tls / ssh / http  recorded so the plain app-layer rules 1000470-1000472 are the only alerts
--   unknown    anything else
--
-- Confirmation: the server's first answer is checked against the same protocol (OpenVPN server
-- reset, PPTP reply, SOCKS method / grant, random-looking answer for encrypted). Both sides
-- matching is the high-confidence alert (1000482).
--
-- Output (flowints / flowvars, read by the rules and shown in the alert metadata):
--   dnsv_tcp     1 dns, 2 openvpn, 3 pptp, 4 socks, 5 tls, 6 ssh, 7 http, 8 encrypted, 9 unknown
--   dnsv_new     1 on the packet where the client's protocol was decided
--   dnsv_ok_new  1 on the server packet that confirmed it
--   dnsv_verdict "p=<proto> conf=<one_side|confirmed> why=<reason> len=<n>"
--   dnsv_state   working state: proto|key|client ip|confirmed|server packets|pending bytes
--
-- No address groups; client = the side that talks to port 53. Lua 5.1 / LuaJIT, Suricata 6 and 7.

local SCRIPT_NAME = "dns_vpn_tcp.lua"

---------------------------------------------------------------- settings
-- DNS server port (the rule headers decide where the engine runs; any other port is
-- treated as "no server port" and the side is taken from the DNS QR bit)
local DNS_PORT = { [53] = true }
local MAX_SERVER_PKTS = 4      -- server payload packets checked for confirmation
local ENTROPY_MIN_LEN = 48     -- shortest first packet judged as "encrypted"
local ENTROPY_SHARE   = 0.85   -- entropy >= this share of the maximum possible for its length

local CODE = { dns = 1, openvpn = 2, pptp = 3, socks = 4, tls = 5, ssh = 6, http = 7, encrypted = 8, unknown = 9 }
local CONFIRMABLE = { openvpn = true, pptp = true, socks = true, encrypted = true }
local HTTP_M = { "GET ", "POST ", "PUT ", "HEAD ", "CONNECT ", "OPTIONS ", "DELETE ", "PATCH ", "SSTP_DUPLEX_POST " }
local PPTP_MAGIC = "\26\43\60\77"

local sbyte, ssub, floor, log = string.byte, string.sub, math.floor, math.log
local function u16(s, i) local a, b = sbyte(s, i, i + 1); if not b then return nil end return a * 256 + b end
local function hex(s) return (string.gsub(s, ".", function(c) return string.format("%02x", sbyte(c)) end)) end
local function unhex(h) return (string.gsub(h, "%x%x", function(x) return string.char(tonumber(x, 16)) end)) end

local function entropy(p)
    local cnt, n = {}, #p
    for i = 1, n do local b = sbyte(p, i); cnt[b] = (cnt[b] or 0) + 1 end
    local h = 0
    for _, c in pairs(cnt) do local f = c / n; h = h - f * log(f) / log(2) end
    return h
end
local function looks_random(p)
    local n = #p
    if n < 32 then return false, 0 end
    local h = entropy(p)
    return h >= ENTROPY_SHARE * (log(math.min(n, 256)) / log(2)), h
end

-- valid DNS query framed for TCP (2-byte length, header, first question)
local function dns_query_ok(p)
    local n = #p
    if n < 14 then return false end
    local L = u16(p, 1)
    if L < 12 then return false end
    local flags = u16(p, 5)
    local qr, op = floor(flags / 32768), floor(flags / 2048) % 16
    if qr ~= 0 or not (op == 0 or op == 4 or op == 5) then return false end
    local qd, an, ar = u16(p, 7), u16(p, 9), u16(p, 13)
    if qd ~= 1 or ar > 4 or (op == 0 and an ~= 0) then return false end
    local pos, total = 15, 0
    while true do                                      -- question name
        local len = sbyte(p, pos)
        if not len then return L + 2 > n end           -- message continues in the next segment
        if len == 0 then break end
        if len >= 64 then return false end             -- no compression in a question name
        total = total + len + 1
        if total > 255 then return false end
        pos = pos + len + 1
    end
    return true
end

-- decide the client's protocol from its first payload; returns proto, key, reason
local function classify(p)
    local n = #p
    local b1, b2, b3 = sbyte(p, 1, 3)
    if dns_query_ok(p) then return "dns", "", "dns_over_tcp" end
    if b1 == 22 and b2 == 3 then return "tls", "", "tls_client_hello" end
    if ssub(p, 1, 4) == "SSH-" then return "ssh", "", "ssh_banner" end
    for _, m in ipairs(HTTP_M) do
        if ssub(p, 1, #m) == m then return "http", "", "http_" .. string.lower(ssub(m, 1, #m - 1)) end
    end
    local L = u16(p, 1)
    -- OpenVPN over TCP: length = rest of the packet, P_CONTROL_HARD_RESET_CLIENT_V2 / V3 with
    -- key id 0, then the 8-byte session id
    if n >= 16 and L == n - 2 and b3 % 8 == 0 and (floor(b3 / 8) == 7 or floor(b3 / 8) == 10) then
        return "openvpn", hex(ssub(p, 4, 11)), floor(b3 / 8) == 7 and "openvpn_hard_reset_v2" or "openvpn_hard_reset_v3"
    end
    -- PPTP control connection: length, message type 1, magic cookie, Start-Control-Connection-Request
    if n >= 16 and L <= n and u16(p, 3) == 1 and ssub(p, 5, 8) == PPTP_MAGIC and u16(p, 9) == 1 then
        return "pptp", "", "pptp_start_control_request"
    end
    -- SOCKS5 greeting: version 5, method count, the methods (and nothing else)
    if b1 == 5 and b2 >= 1 and b2 <= 10 and n == 2 + b2 then
        local ok = true
        for i = 3, n do local m = sbyte(p, i); if m > 9 and m < 128 then ok = false end end
        if ok then return "socks", "5", "socks5_greeting" end
    end
    -- SOCKS4 / 4a request: version 4, CONNECT or BIND, port, address, user id ending in 0
    if b1 == 4 and (b2 == 1 or b2 == 2) and n >= 9 and n <= 300 and sbyte(p, n) == 0 then
        return "socks", "4", "socks4_request"
    end
    -- anything with exact DNS framing is DNS-like (crafted DNS is the DNS-ANOM rules' job)
    if n >= 14 and L == n - 2 then return "dns", "", "dns_framing" end
    if n >= ENTROPY_MIN_LEN then
        local r, h = looks_random(p)
        if r then return "encrypted", "", string.format("entropy=%.1f", h) end
    end
    return "unknown", "", "no_known_protocol"
end

-- does the server's answer speak the same protocol?
local function confirm(st, p)
    local n = #p
    local b1, b2, b3 = sbyte(p, 1, 3)
    if st.proto == "openvpn" then
        -- P_CONTROL_HARD_RESET_SERVER_V2, key id 0; with no tls-crypt the client's session id is echoed
        if n >= 16 and u16(p, 1) <= n - 2 and b3 == 64 then
            if st.key ~= "" and string.find(p, unhex(st.key), 1, true) then return "openvpn_server_reset+session_echo" end
            return "openvpn_server_reset"
        end
    elseif st.proto == "pptp" then
        if n >= 16 and u16(p, 3) == 1 and ssub(p, 5, 8) == PPTP_MAGIC and u16(p, 9) == 2 then return "pptp_start_control_reply" end
    elseif st.proto == "socks" then
        if st.key == "5" and n == 2 and b1 == 5 and (b2 <= 9 or b2 == 255) then return "socks5_method_reply" end
        if st.key == "4" and n == 8 and b1 == 0 and b2 >= 90 and b2 <= 93 then return "socks4_reply" end
    elseif st.proto == "encrypted" then
        if u16(p, 1) ~= n - 2 then
            local r, h = looks_random(p)
            if r then return string.format("server_entropy=%.1f", h) end
        end
    end
    return nil
end

---------------------------------------------------------------- flow variables
local V = { "dnsv_state", "dnsv_verdict" }
local I = { "dnsv_tcp", "dnsv_new", "dnsv_ok_new" }
local VI, II = {}, {}
for i, v in ipairs(V) do VI[v] = i - 1 end
for i, v in ipairs(I) do II[v] = i - 1 end
local getvar = SCFlowvarGet or ScFlowvarGet
local function setvar(n, s) s = tostring(s); SCFlowvarSet(VI[n], s, #s) end
local function getv(n) if not getvar then return nil end local ok, v = pcall(getvar, VI[n]); if ok then return v end return nil end
local function setint(n, v) SCFlowintSet(II[n], floor(v)) end

local function get_state()
    local s = getv("dnsv_state")
    if not s or s == "" then return nil end
    local pr, key, cip, ok, sn, pend = string.match(s, "^([^|]+)|([^|]*)|([^|]+)|(%d)|(%d+)|(%x*)$")
    if not pr then return nil end
    return { proto = pr, key = key, cip = cip, ok = tonumber(ok), sn = tonumber(sn), pend = pend }
end
local function put_state(st)
    setvar("dnsv_state", table.concat({ st.proto, st.key, st.cip, st.ok, st.sn, st.pend or "" }, "|"))
end

---------------------------------------------------------------- Suricata entry points
function init(args)
    local needs = {}
    needs["payload"] = tostring(true)
    needs["flowvar"] = V
    needs["flowint"] = I
    return needs
end

local function run(p)
    local _, sip, dip, _, sp, dp = SCPacketTuple()
    local st = get_state()
    local new, ok_new = 0, 0
    local to_server = (DNS_PORT[dp] and not DNS_PORT[sp]) or (DNS_PORT[dp] and DNS_PORT[sp] and (not st or st.cip == sip))
    if not st then
        if to_server then
            -- a 2-byte DNS length sent alone: keep it and decide on the next segment
            if #p <= 2 then
                put_state({ proto = "pending", key = "", cip = sip, ok = 0, sn = 0, pend = hex(p) })
                return 0, 0, 0
            end
        elseif ssub(p, 1, 4) == "SSH-" then
            st = { proto = "ssh", key = "", cip = dip, ok = 0, sn = 0 }   -- SSH server speaks first
            put_state(st)
            setvar("dnsv_verdict", "p=ssh conf=one_side why=ssh_server_banner len=" .. #p)
            return CODE.ssh, 0, 0
        else
            return 0, 0, 0                                               -- wait for the client
        end
    end
    if st and st.proto == "pending" then
        if not to_server then return 0, 0, 0 end
        p = unhex(st.pend) .. p
        st = nil
    end
    if not st then
        local pr, key, why = classify(p)
        st = { proto = pr, key = key, cip = sip, ok = 0, sn = 0 }
        put_state(st)
        setvar("dnsv_verdict", string.format("p=%s conf=one_side why=%s len=%d", pr, why, #p))
        return CODE[pr], 1, 0
    end
    if not to_server and st.ok == 0 and CONFIRMABLE[st.proto] and st.sn < MAX_SERVER_PKTS then
        st.sn = st.sn + 1
        local why = confirm(st, p)
        if why then st.ok = 1; ok_new = 1 end
        put_state(st)
        if why then
            setvar("dnsv_verdict", string.format("p=%s conf=confirmed why=%s len=%d", st.proto, why, #p))
        end
    end
    return CODE[st.proto] or 0, new, ok_new
end

local warned = false
function match(args)
    local p = args["payload"]
    local code, new, ok_new = 0, 0, 0
    if p and #p > 0 then
        local ok, c, nw, on = pcall(run, p)
        if ok then
            code, new, ok_new = c or 0, nw or 0, on or 0
        elseif not warned then
            warned = true
            SCLogWarning(SCRIPT_NAME .. " error: " .. tostring(c))
        end
    end
    if code > 0 then setint("dnsv_tcp", code) end
    setint("dnsv_new", new)
    setint("dnsv_ok_new", ok_new)
    return 0
end
