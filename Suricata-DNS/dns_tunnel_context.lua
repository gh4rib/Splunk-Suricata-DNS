-- dns_tunnel_context.lua
-- Context for DNS tunnel alerts. Rule 1000200 runs this script on every DNS query
-- and never alerts itself (noalert). For each client and parent domain it keeps a
-- short history, and writes it to flow variables. Suricata adds those to every alert
-- on the same flow, under "metadata" in the alert JSON, so each DNS tunnel alert
-- (and any other alert on that DNS flow) shows:
--
--   flowvars  dnst_client      client IP that sent the query
--             dnst_resolver    DNS server it was sent to
--             dnst_domain      parent domain receiving the data
--             dnst_encoding    hex, base32, base64, alphanumeric or other
--             dnst_qtypes      record types used to this domain, e.g. "NULL,TXT"
--             dnst_tool_hint   a guess from the encoding and record types
--             dnst_first_seen  first query of this window (UTC)
--             dnst_samples     the last 3 different query names, " | " between them
--   flowints  dnst_queries     queries from this client to this domain in the window
--             dnst_unique      different subdomains among them
--             dnst_bytes       bytes of subdomain text sent (upload volume)
--             dnst_seconds     seconds from the first query to this one
--             dnst_per_min     queries per minute (counted over at least one minute)
--
-- Only names with a subdomain of MIN_SUB_LEN characters or more are tracked, and
-- allowlisted domains are skipped. Each Suricata worker thread keeps its own history;
-- queries from one UDP socket stay in one thread.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).

local SCRIPT_NAME = "dns_tunnel_context.lua"

---------------------------------------------------------------- settings
local WINDOW      = 600    -- seconds of history per client and domain
local MIN_SUB_LEN = 10     -- shorter subdomains (www, mail, img-01 ...) are not tracked
local SAMPLES     = 3      -- query names kept as samples
local MAX_SEEN    = 2000   -- different subdomains remembered per client and domain
local MAX_KEYS    = 5000   -- memory guard: client+domain pairs per thread

local CC_SLD = { co = true, com = true, net = true, org = true, ac = true, gov = true,
                 edu = true, mil = true, sch = true, id = true, ne = true, go = true, ["or"] = true }

---------------------------------------------------------------- allowlist (same code in every script)
-- Names under a domain in this file are ignored. If the file cannot be read, the
-- short built-in list is used and a warning is written to suricata.log.
local ALLOWLIST_FILE = "/etc/suricata/dns-tunnel-allowlist.txt"
local BUILTIN_ALLOW  = { "azure.com", "windows.net", "microsoft.com", "microsoftonline.com",
                         "office.com", "office365.com", "sophosxl.net", "spamhaus.org" }
local allow = nil

local function load_allow()
    allow = {}
    local f = io and io.open(ALLOWLIST_FILE, "r")
    if f then
        for line in f:lines() do
            local d = string.lower(string.match(line, "^%s*([^%s#]+)") or "")
            d = string.gsub(d, "^%*?%.", "")
            d = string.gsub(d, "%.$", "")
            if d ~= "" then allow[d] = true end
        end
        f:close()
    else
        for _, d in ipairs(BUILTIN_ALLOW) do allow[d] = true end
        SCLogWarning(SCRIPT_NAME .. ": cannot read " .. ALLOWLIST_FILE .. ", using the built-in allowlist")
    end
end

-- true when the name, or any parent of it, is on the allowlist. name must be lower case.
local function allowed(name)
    if not allow then load_allow() end
    local s = string.gsub(name, "%.$", "")
    while s do
        if allow[s] then return true end
        s = string.match(s, "^[^.]*%.(.+)$")
    end
    return false
end

---------------------------------------------------------------- helpers
local state, nkeys, calls = {}, 0, 0

local function split_name(name)
    local labels = {}
    for l in string.gmatch(name, "[^.]+") do labels[#labels + 1] = l end
    local n = #labels
    if n < 3 then return nil end
    local keep = 2
    if n >= 4 and #labels[n] == 2 and CC_SLD[string.lower(labels[n - 1])] then keep = 3 end
    return string.lower(table.concat(labels, ".", n - keep + 1, n)),
           table.concat(labels, ".", 1, n - keep), string.lower(labels[n])
end

local function encoding(s)
    s = string.gsub(s, "%.", "")
    if string.find(s, "^[0-9a-f]+$") or string.find(s, "^[0-9A-F]+$") then return "hex" end
    if string.find(s, "^[a-z2-7]+$") or string.find(s, "^[A-Z2-7]+$") then return "base32" end
    if string.find(s, "^[%w+/=_-]+$") and string.find(s, "%l") and string.find(s, "%u") then return "base64" end
    if string.find(s, "^[%w_-]+$") then return "alphanumeric" end
    return "other"
end

local function tool_hint(enc, qt, name)
    if string.find(name, "=auth.", 1, true) or string.find(name, "=connect.", 1, true) then return "dns2tcp-like" end
    if qt["NULL"] then return "iodine-like (NULL records)" end
    if enc == "base32" and qt["TXT"] then return "dnstt-like (base32 + TXT)" end
    if enc == "base32" then return "iodine or dnstt-like (base32)" end
    if enc == "hex" and (qt["TXT"] or qt["CNAME"] or qt["MX"]) then return "dnscat2-like (hex)" end
    if enc == "hex" then return "hex encoded data" end
    if enc == "base64" then return "iodine or dns2tcp-like (base64)" end
    return "unknown"
end

local function keys_sorted(t)
    local k = {}
    for name in pairs(t) do k[#k + 1] = name end
    table.sort(k)
    return table.concat(k, ",")
end

local function utc(t)
    if os and os.date then return os.date("!%Y-%m-%dT%H:%M:%SZ", t) end
    return tostring(t)
end

local function sweep(now)
    for k, e in pairs(state) do
        if now - e.start > WINDOW then state[k] = nil; nkeys = nkeys - 1 end
    end
    if nkeys > MAX_KEYS then state = {}; nkeys = 0 end
end

local function setvar(i, s) SCFlowvarSet(i, s, #s) end

---------------------------------------------------------------- Suricata entry points
function init(args)
    local needs = {}
    needs["dns.request"] = tostring(true)
    -- flowvar index:   0              1               2             3
    needs["flowvar"] = {"dnst_client", "dnst_resolver", "dnst_domain", "dnst_encoding",
    --                   4              5                6                  7
                        "dnst_qtypes", "dnst_tool_hint", "dnst_first_seen", "dnst_samples"}
    -- flowint index:   0               1              2             3               4
    needs["flowint"] = {"dnst_queries", "dnst_unique", "dnst_bytes", "dnst_seconds", "dnst_per_min"}
    return needs
end

local function run()
    local queries = DnsGetQueries()
    if type(queries) ~= "table" then return 0 end
    local _, client, resolver = SCFlowTuple()
    local _, now = SCFlowTimestamps()
    if not client or not now then return 0 end

    calls = calls + 1
    if calls % 5000 == 0 or nkeys > MAX_KEYS then sweep(now) end

    for _, q in pairs(queries) do
        local name, qtype = q["rrname"], q["type"]
        if name then
            local parent, sub, tld = split_name(name)
            if parent and #sub >= MIN_SUB_LEN and tld ~= "arpa" and tld ~= "local"
               and not allowed(string.lower(name)) then
                local key = client .. "|" .. parent
                local e = state[key]
                if not e or now - e.start > WINDOW then
                    if not e then nkeys = nkeys + 1 end
                    e = { start = now, queries = 0, unique = 0, bytes = 0, nseen = 0,
                          seen = {}, qtypes = {}, samples = {} }
                    state[key] = e
                end
                e.queries = e.queries + 1
                if qtype then e.qtypes[qtype] = true end
                local lsub = string.lower(sub)
                if not e.seen[lsub] then
                    e.unique = e.unique + 1
                    e.bytes = e.bytes + #sub
                    if e.nseen < MAX_SEEN then e.seen[lsub] = true; e.nseen = e.nseen + 1 end
                    e.samples[#e.samples + 1] = name
                    if #e.samples > SAMPLES then table.remove(e.samples, 1) end
                end

                local secs = now - e.start
                local enc = encoding(sub)
                setvar(0, client)
                setvar(1, resolver)
                setvar(2, parent)
                setvar(3, enc)
                setvar(4, keys_sorted(e.qtypes))
                setvar(5, tool_hint(enc, e.qtypes, string.lower(name)))
                setvar(6, utc(e.start))
                setvar(7, table.concat(e.samples, " | "))
                SCFlowintSet(0, e.queries)
                SCFlowintSet(1, e.unique)
                SCFlowintSet(2, e.bytes)
                SCFlowintSet(3, math.floor(secs))
                SCFlowintSet(4, math.floor(e.queries * 60 / math.max(secs, 60)))
            end
        end
    end
    return 1
end

local warned = false
function match(args)
    local ok, res = pcall(run)
    if ok then return res end
    if not warned then warned = true; SCLogWarning(SCRIPT_NAME .. " error: " .. tostring(res)) end
    return 0
end
