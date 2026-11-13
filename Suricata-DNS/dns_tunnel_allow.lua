-- dns_tunnel_allow.lua
-- Exclusion check for the rules in local-dns-tunnel.rules. Put it as the last
-- detection option of a rule (lua:dns_tunnel_allow.lua;). It matches when the query
-- name is NOT on the allowlist, so queries to allowlisted domains never alert.
-- It only runs for queries that already passed the rule's other options.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).

local SCRIPT_NAME = "dns_tunnel_allow.lua"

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

---------------------------------------------------------------- Suricata entry points
function init(args)
    local needs = {}
    needs["dns.request"] = tostring(true)
    return needs
end

local function run()
    local queries = DnsGetQueries()
    if type(queries) ~= "table" then return 0 end
    for _, q in pairs(queries) do
        local name = q["rrname"]
        if name and not allowed(string.lower(name)) then return 1 end
    end
    return 0
end

local warned = false
function match(args)
    local ok, res = pcall(run)
    if ok then return res end
    if not warned then warned = true; SCLogWarning(SCRIPT_NAME .. " error: " .. tostring(res)) end
    return 1   -- on an error, do not hide the alert
end
