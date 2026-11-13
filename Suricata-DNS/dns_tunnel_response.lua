-- dns_tunnel_response.lua
-- Suricata 6 Lua detection script for DNS answers. A tunnel must also send data back
-- to the client, so it looks for large TXT / NULL answers that are binary or encoded,
-- and for long encoded CNAME / MX targets.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).
--
-- Note: Suricata 6 hands the answer data to Lua as text. Bytes that are not valid text
-- are replaced, so lengths of binary answers are larger than on the wire.
--
-- On a match it stores the result in flow variables, which Suricata writes into the
-- alert JSON under "metadata":
--   metadata.flowvars[].dnst_answer   why it matched: TXT binary, TXT encoded, NULL,
--                                     CNAME encoded or MX encoded
--   metadata.flowints.dnst_answer_len length of the answer data

---------------------------------------------------------------- settings
local TXT_MIN_LEN   = 200    -- total TXT data in one answer before it is examined
local NULL_MIN_LEN  = 50     -- total NULL data in one answer
local NAME_MIN_LEN  = 100    -- CNAME / MX target length
local ENTROPY_MIN   = 4.5    -- bits per character: base32 / base64 data
local BINARY_RATIO  = 0.10   -- share of non-text bytes that marks an answer as binary
local DEBUG         = false

-- Normal TXT records that are long and look random. Checked at the start of the data.
local TXT_OK_PREFIX = { "v=spf1", "v=dkim1", "v=dmarc1", "k=rsa", "p=", "google-site-verification",
                        "ms=", "v=tlsrpt", "v=sts", "v=bimi1" }

local SCRIPT_NAME = "dns_tunnel_response.lua"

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

local function binary_ratio(s)
    local _, bad = string.gsub(s, "[^\32-\126]", "")
    return bad / #s
end

-- True when the text looks like encoded data: base32 / base64 (high entropy)
-- or hex / decimal (many digits, mixed tightly with letters).
local function looks_encoded(s)
    local n = #s
    if n == 0 then return false end
    if entropy(s) >= ENTROPY_MIN then return true end
    local digits, changes, prev = 0, 0, nil
    for i = 1, n do
        local b = string.byte(s, i)
        local isdigit = (b >= 48 and b <= 57)
        if isdigit then digits = digits + 1 end
        if prev ~= nil and prev ~= isdigit then changes = changes + 1 end
        prev = isdigit
    end
    return digits / n >= 0.30 and changes / n >= 0.20
end

local function mark(reason, len)
    SCFlowvarSet(0, reason, #reason)
    SCFlowintSet(0, len)
    return 1
end

local function known_txt(s)
    local head = string.lower(string.sub(s, 1, 30))
    for i = 1, #TXT_OK_PREFIX do
        if string.sub(head, 1, #TXT_OK_PREFIX[i]) == TXT_OK_PREFIX[i] then return true end
    end
    return false
end

local function run()
    local answers = DnsGetAnswers()
    if type(answers) ~= "table" then return 0 end
    local first = answers[0] or answers[1]         -- the first answer carries the queried name
    if first and first["rrname"] and allowed(string.lower(first["rrname"])) then return 0 end

    local txt, null, qname = {}, {}, ""
    for _, a in pairs(answers) do
        local t, d = a["type"], a["addr"]
        if d then
            qname = a["rrname"] or qname
            if t == "TXT" then txt[#txt + 1] = d
            elseif t == "NULL" then null[#null + 1] = d
            elseif (t == "CNAME" or t == "MX") and #d >= NAME_MIN_LEN then
                local data = string.gsub(d, "%.", "")
                if looks_encoded(data) then
                    if DEBUG then SCLogNotice("dns_tunnel_response: long encoded " .. t .. " for " .. qname) end
                    return mark(t .. " encoded", #d)
                end
            end
        end
    end

    local n = table.concat(null)
    if #n >= NULL_MIN_LEN then
        if DEBUG then SCLogNotice("dns_tunnel_response: NULL answer len=" .. #n .. " for " .. qname) end
        return mark("NULL", #n)
    end

    local s = table.concat(txt)
    if #s >= TXT_MIN_LEN and not known_txt(s) and not string.find(string.lower(qname), "._domainkey.", 1, true) then
        local br = binary_ratio(s)
        if br >= BINARY_RATIO or (not string.find(s, " ", 1, true) and looks_encoded(s)) then
            if DEBUG then SCLogNotice(string.format("dns_tunnel_response: TXT len=%d binary=%.2f for %s", #s, br, qname)) end
            if br >= BINARY_RATIO then return mark("TXT binary", #s) end
            return mark("TXT encoded", #s)
        end
    end
    return 0
end

---------------------------------------------------------------- Suricata entry points
function init(args)
    local needs = {}
    needs["dns.response"] = tostring(true)
    needs["flowvar"] = {"dnst_answer"}       -- index 0
    needs["flowint"] = {"dnst_answer_len"}   -- index 0
    return needs
end

local warned = false
function match(args)
    local ok, res = pcall(run)
    if ok then return res end
    if not warned then warned = true; SCLogWarning(SCRIPT_NAME .. " error: " .. tostring(res)) end
    return 0
end
