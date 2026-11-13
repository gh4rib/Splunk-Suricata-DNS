-- ddns_lib.lua
-- Shared code for the dynamic DNS rules in local-ddns.rules (sids 1000301-1000307).
-- Rules do not load this file directly: each ddns_*.lua wrapper sets DDNS_MODE and
-- loads this file from its own directory with dofile().
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).
--
-- Modes (set by the wrapper):
--   ddns, expose, device, update   DNS query for a name in that category       1000301-1000304
--   tunnel                          encoded data or TXT/NULL under a DDNS host  1000305
--   answer                          DDNS name resolved to an address            1000306
--   sni                             TLS connection to a DDNS / expose host      1000307
--
-- On a match these flow variables are set; Suricata adds them to the alert JSON
-- under "metadata" (they use the prefix ddns_, so they never mix with the dnst_ ones):
--   flowvars  ddns_client       client IP
--             ddns_server       DNS server (query/answer) or TLS server (sni)
--             ddns_provider     provider, from ddns-domains.txt
--             ddns_category     ddns, expose, device or update
--             ddns_zone         the listed domain that matched, e.g. duckdns.org
--             ddns_host         the host someone registered, e.g. myhost.duckdns.org
--             ddns_name         the full query name or TLS server name
--             ddns_qtype        record type of the query
--             ddns_hosts_seen   up to 5 hosts of this category this client used recently
--             ddns_first_seen   first time this client used this host (UTC)
--             ddns_reason       tunnel mode: why it matched
--             ddns_resolved     answer mode: addresses and CNAME targets in the answer
--   flowints  ddns_lookups      times this client used this host in the window
--             ddns_hosts        different hosts of this category the client used
--             ddns_sub_len      tunnel mode: characters in front of the host
--             ddns_ttl          answer mode: lowest TTL in the answer

---------------------------------------------------------------- settings
local DOMAINS_FILE    = "/etc/suricata/ddns-domains.txt"
local EXCEPTIONS_FILE = "/etc/suricata/ddns-exceptions.txt"
local WINDOW          = 600    -- seconds: history per client, and pause before the same
                               -- client + host alerts again (query, answer, sni modes)
local HOSTS_SHOWN     = 5      -- hosts listed in ddns_hosts_seen
local MAX_CLIENTS     = 5000   -- memory guard: clients kept per thread
local SUB_MIN_LEN     = 25     -- tunnel mode: characters of data in front of the host
local SUB_MIN_ENTROPY = 3.5    -- tunnel mode: bits per character for that data
local TUNNEL_QTYPES   = { TXT = true, NULL = true }   -- tunnel mode: record types that alone match

---------------------------------------------------------------- mode
local MODE = DDNS_MODE
local QUERY_MODES = { ddns = true, expose = true, device = true, update = true }
local NAME = "ddns_lib.lua (" .. tostring(MODE) .. ")"

---------------------------------------------------------------- lists
local list, except = nil, nil

local function read_list(path, with_meta)
    local f = io and io.open(path, "r")
    if not f then return nil end
    local t = {}
    for line in f:lines() do
        line = string.gsub(line, "#.*$", "")
        local d, cat, prov = string.match(line, "^%s*(%S+)%s*(%S*)%s*(%S*)")
        if d then
            d = string.lower(d)
            d = string.gsub(d, "^%*?%.", "")
            d = string.gsub(d, "%.$", "")
            if with_meta then
                t[d] = { cat = (cat ~= "" and string.lower(cat)) or "ddns",
                         prov = (prov ~= "" and prov) or "unknown" }
            else
                t[d] = true
            end
        end
    end
    f:close()
    return t
end

local function load_lists()
    list = read_list(DOMAINS_FILE, true)
    if not list then
        list = {}
        SCLogWarning(NAME .. ": cannot read " .. DOMAINS_FILE .. ", the DDNS rules cannot match")
    end
    except = read_list(EXCEPTIONS_FILE, false) or {}
end

-- longest listed suffix of name: returns the key and its value
local function suffix_lookup(t, name)
    local s = name
    while s do
        local v = t[s]
        if v then return s, v end
        s = string.match(s, "^[^.]*%.(.+)$")
    end
    return nil
end

-- name -> zone, entry, host, sub, lname  (nil when not listed or on the exception list)
--   zone  listed domain, e.g. duckdns.org
--   host  zone plus the label in front of it, e.g. myhost.duckdns.org
--   sub   everything in front of host, e.g. "a.b" for a.b.myhost.duckdns.org
local function classify(name)
    if not list then load_lists() end
    local lname = string.gsub(string.lower(name), "%.$", "")
    if suffix_lookup(except, lname) then return nil end
    local zone, entry = suffix_lookup(list, lname)
    if not zone then return nil end
    local host, sub = zone, ""
    if #lname > #zone and entry.cat ~= "update" then
        local left = string.sub(lname, 1, #lname - #zone - 1)
        local label = string.match(left, "([^.]+)$") or left
        host = label .. "." .. zone
        if #left > #label then sub = string.sub(left, 1, #left - #label - 1) end
    end
    return zone, entry, host, sub, lname
end

---------------------------------------------------------------- helpers
local LOG2 = math.log(2)
local function entropy(s)
    local n = #s
    if n == 0 then return 0 end
    local count = {}
    for i = 1, n do
        local b = string.byte(s, i)
        count[b] = (count[b] or 0) + 1
    end
    local h = 0
    for _, c in pairs(count) do
        local p = c / n
        h = h - p * math.log(p)
    end
    return h / LOG2
end

local function utc(t)
    if os and os.date then return os.date("!%Y-%m-%dT%H:%M:%SZ", t) end
    return tostring(t)
end

---------------------------------------------------------------- per-client history
local state, nclients, calls = {}, 0, 0

local function sweep(now)
    for k, e in pairs(state) do
        if now - e.start > WINDOW then state[k] = nil; nclients = nclients - 1 end
    end
    if nclients > MAX_CLIENTS then state = {}; nclients = 0 end
end

-- records one use of host by client; returns the client's entry and the host's entry
local function remember(client, host, now)
    calls = calls + 1
    if calls % 5000 == 0 or nclients > MAX_CLIENTS then sweep(now) end
    local e = state[client]
    if not e or now - e.start > WINDOW then
        if not e then nclients = nclients + 1 end
        e = { start = now, hosts = {}, order = {}, nhosts = 0 }
        state[client] = e
    end
    local h = e.hosts[host]
    if not h then
        h = { count = 0, first = now, alerted = nil }
        e.hosts[host] = h
        e.nhosts = e.nhosts + 1
        e.order[#e.order + 1] = host
        if #e.order > HOSTS_SHOWN then table.remove(e.order, 1) end
    end
    h.count = h.count + 1
    return e, h
end

-- true once per client + host per WINDOW
local function first_alert(h, now)
    if h.alerted and now - h.alerted <= WINDOW then return false end
    h.alerted = now
    return true
end

---------------------------------------------------------------- flow variables
local VARS = { "ddns_client", "ddns_server", "ddns_provider", "ddns_category", "ddns_zone",
               "ddns_host", "ddns_name", "ddns_qtype", "ddns_hosts_seen", "ddns_first_seen",
               "ddns_reason", "ddns_resolved" }
local INTS = { "ddns_lookups", "ddns_hosts", "ddns_sub_len", "ddns_ttl" }
local VI, II = {}, {}
for i, v in ipairs(VARS) do VI[v] = i - 1 end
for i, v in ipairs(INTS) do II[v] = i - 1 end

local function setvar(name, value)
    if value == nil then return end
    value = tostring(value)
    SCFlowvarSet(VI[name], value, #value)
end
local function setint(name, value)
    if value == nil then return end
    SCFlowintSet(II[name], math.floor(value))
end

local function set_common(client, server, zone, entry, host, name, e, h)
    setvar("ddns_client", client)
    setvar("ddns_server", server)
    setvar("ddns_provider", entry.prov)
    setvar("ddns_category", entry.cat)
    setvar("ddns_zone", zone)
    setvar("ddns_host", host)
    setvar("ddns_name", name)
    setvar("ddns_hosts_seen", table.concat(e.order, ", "))
    setvar("ddns_first_seen", utc(h.first))
    setint("ddns_lookups", h.count)
    setint("ddns_hosts", e.nhosts)
end

---------------------------------------------------------------- modes
local function flow_info()
    local _, client, server = SCFlowTuple()
    local _, now = SCFlowTimestamps()
    return client, server, now
end

local function run_query()
    local queries = DnsGetQueries()
    if type(queries) ~= "table" then return 0 end
    local client, server, now = flow_info()
    if not client or not now then return 0 end
    for _, q in pairs(queries) do
        local name = q["rrname"]
        if name then
            local zone, entry, host, sub, lname = classify(name)
            if zone and entry.cat == MODE then
                local e, h = remember(client, host, now)
                if first_alert(h, now) then
                    set_common(client, server, zone, entry, host, lname, e, h)
                    setvar("ddns_qtype", q["type"])
                    return 1
                end
            end
        end
    end
    return 0
end

local function run_tunnel()
    local queries = DnsGetQueries()
    if type(queries) ~= "table" then return 0 end
    local client, server, now = flow_info()
    if not client or not now then return 0 end
    for _, q in pairs(queries) do
        local name, qtype = q["rrname"], q["type"]
        if name then
            local zone, entry, host, sub, lname = classify(name)
            -- labels starting with "_" are service names (_acme-challenge, _dmarc ...): not data
            if zone and entry.cat ~= "update" and sub ~= "" and string.sub(sub, 1, 1) ~= "_" then
                local data = string.gsub(sub, "%.", "")
                local reason = nil
                if #data >= SUB_MIN_LEN then
                    local ent = entropy(data)
                    if ent >= SUB_MIN_ENTROPY then
                        reason = string.format("encoded data in front of the host: %d characters, entropy %.2f", #data, ent)
                    end
                end
                if not reason and qtype and TUNNEL_QTYPES[qtype] then
                    reason = qtype .. " query for a name under a DDNS host"
                end
                if reason then
                    local e, h = remember(client, host, now)
                    set_common(client, server, zone, entry, host, lname, e, h)
                    setvar("ddns_qtype", qtype)
                    setvar("ddns_reason", reason)
                    setint("ddns_sub_len", #data)
                    return 1
                end
            end
        end
    end
    return 0
end

local function run_answer()
    local answers = DnsGetAnswers()
    if type(answers) ~= "table" then return 0 end
    local first = answers[0] or answers[1]
    if not first or not first["rrname"] then return 0 end
    local zone, entry, host, sub, lname = classify(first["rrname"])
    if not zone then return 0 end

    local resolved, has_addr, ttl = {}, false, nil
    for _, a in pairs(answers) do
        local t, d = a["type"], a["addr"]
        if d and (t == "A" or t == "AAAA" or t == "CNAME") then
            resolved[#resolved + 1] = d
            if t ~= "CNAME" then has_addr = true end
            local at = tonumber(a["ttl"])
            if at and (not ttl or at < ttl) then ttl = at end
        end
    end
    if not has_addr then return 0 end

    local client, server, now = flow_info()
    if not client or not now then return 0 end
    local e, h = remember(client, host, now)
    if not first_alert(h, now) then return 0 end
    set_common(client, server, zone, entry, host, lname, e, h)
    setvar("ddns_resolved", table.concat(resolved, ", "))
    setint("ddns_ttl", ttl)
    return 1
end

local function run_sni()
    local sni = TlsGetSNI()
    if not sni or sni == "" then return 0 end
    local zone, entry, host, sub, lname = classify(sni)
    if not zone then return 0 end
    local client, server, now = flow_info()
    if not client or not now then return 0 end
    local e, h = remember(client, host, now)
    if not first_alert(h, now) then return 0 end
    set_common(client, server, zone, entry, host, lname, e, h)
    return 1
end

---------------------------------------------------------------- Suricata entry points
function init(args)
    local needs = {}
    if MODE == "answer" then
        needs["dns.response"] = tostring(true)
    elseif MODE == "sni" then
        needs["tls"] = tostring(true)
    else
        needs["dns.request"] = tostring(true)
    end
    needs["flowvar"] = VARS
    needs["flowint"] = INTS
    return needs
end

local runner
if QUERY_MODES[MODE] then runner = run_query
elseif MODE == "tunnel" then runner = run_tunnel
elseif MODE == "answer" then runner = run_answer
elseif MODE == "sni" then runner = run_sni
end

local warned = false
function match(args)
    if not runner then
        if not warned then warned = true; SCLogWarning(NAME .. ": unknown DDNS_MODE") end
        return 0
    end
    local ok, res = pcall(runner)
    if ok then return res end
    if not warned then warned = true; SCLogWarning(NAME .. " error: " .. tostring(res)) end
    return 0
end
