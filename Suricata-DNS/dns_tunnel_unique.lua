-- dns_tunnel_unique.lua
-- Suricata 6 Lua detection script with memory. For each client and parent domain it
-- counts, inside a time window, how many different subdomains were asked and how many
-- bytes of subdomain text were sent. It matches once per window when either limit is
-- reached. This finds slow tunnels and tunnels with short names that per-query rules miss.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).
--
-- Note: Suricata keeps one copy of this script per worker thread, so each thread counts
-- on its own. Queries sent from one UDP socket stay in one flow and one thread.
--
-- The alert itself carries client, domain, samples and counts from
-- dns_tunnel_context.lua (rule 1000200); see that script for the field list.

---------------------------------------------------------------- settings
local WINDOW      = 300    -- seconds
local UNIQ_MAX    = 50     -- different subdomains of one parent domain, per client, per window
local BYTES_MAX   = 5000   -- bytes of subdomain text to one parent domain, per client, per window
local MIN_SUB_LEN = 10     -- subdomains shorter than this are not counted (www, mail, img-01 ...)
local MAX_KEYS    = 5000   -- memory guard: most client+domain pairs kept per thread
local LOG_MATCH   = true   -- write client, domain and counters to suricata.log on a match

local CC_SLD = { co = true, com = true, net = true, org = true, ac = true, gov = true,
                 edu = true, mil = true, sch = true, id = true, ne = true, go = true, ["or"] = true }

local SCRIPT_NAME = "dns_tunnel_unique.lua"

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

---------------------------------------------------------------- state (kept between packets)
local state = {}      -- key "client|parent" -> { start, uniq, bytes, seen = {}, done }
local nkeys = 0
local calls = 0

local function split_name(name)
    local labels = {}
    for l in string.gmatch(name, "[^.]+") do labels[#labels + 1] = l end
    local n = #labels
    if n < 3 then return nil end
    local keep = 2
    if n >= 4 and #labels[n] == 2 and CC_SLD[labels[n - 1]] then keep = 3 end
    return table.concat(labels, ".", n - keep + 1, n), table.concat(labels, ".", 1, n - keep), labels[n]
end

local function sweep(now)
    for k, e in pairs(state) do
        if now - e.start > WINDOW then state[k] = nil; nkeys = nkeys - 1 end
    end
    if nkeys > MAX_KEYS then state = {}; nkeys = 0 end   -- still too big: start again
end

local function run()
    local queries = DnsGetQueries()
    if type(queries) ~= "table" then return 0 end
    local _, client = SCFlowTuple()
    local _, now = SCFlowTimestamps()          -- time of the last packet in the flow, seconds
    if not client or not now then return 0 end

    calls = calls + 1
    if calls % 2000 == 0 or nkeys > MAX_KEYS then sweep(now) end

    local hit = 0
    for _, q in pairs(queries) do
        local name = q["rrname"]
        if name then
            local parent, sub, tld = split_name(string.lower(name))
            if parent and #sub >= MIN_SUB_LEN and tld ~= "arpa" and tld ~= "local" and not allowed(string.lower(name)) then
                local key = client .. "|" .. parent
                local e = state[key]
                if not e or now - e.start > WINDOW then
                    if not e then nkeys = nkeys + 1 end
                    e = { start = now, uniq = 0, bytes = 0, seen = {}, done = false }
                    state[key] = e
                end
                if not e.done and not e.seen[sub] then
                    e.seen[sub] = true
                    e.uniq = e.uniq + 1
                    e.bytes = e.bytes + #sub
                    if e.uniq >= UNIQ_MAX or e.bytes >= BYTES_MAX then
                        e.done = true      -- one alert per client+domain per window
                        e.seen = {}        -- free memory
                        hit = 1
                        if LOG_MATCH then
                            SCLogNotice(string.format("dns_tunnel_unique: client=%s domain=%s unique=%d bytes=%d seconds=%d",
                                client, parent, e.uniq, e.bytes, now - e.start))
                        end
                    end
                end
            end
        end
    end
    return hit
end

---------------------------------------------------------------- Suricata entry points
function init(args)
    local needs = {}
    needs["dns.request"] = tostring(true)
    return needs
end

local warned = false
function match(args)
    local ok, res = pcall(run)
    if ok then return res end
    if not warned then warned = true; SCLogWarning(SCRIPT_NAME .. " error: " .. tostring(res)) end
    return 0
end
