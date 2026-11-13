-- dns_tunnel_score.lua
-- Suricata 6 Lua detection script. Scores each DNS query name for tunnel signs:
-- Shannon entropy, length of the subdomain part, longest label, hex-like digit pattern,
-- share of vowels and the record type. It matches when the score reaches SCORE_MIN.
--
-- Why a score and not entropy alone: on names of 30-100 characters, normal text has
-- about 3.8-4.3 bits per character and hex data about 3.6-3.9, so they overlap. Only
-- base32 (about 4.6) and base64 (about 5.1+) stand clear. The other signs cover hex.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).
--
-- On a match it stores the result in flow variables, which Suricata writes into the
-- alert JSON under "metadata":
--   metadata.flowints.dnst_score    score of the query name
--   metadata.flowints.dnst_sub_len  length of the subdomain part, without dots
--   metadata.flowints.dnst_longest  longest single label
--   metadata.flowvars[].dnst_entropy  Shannon entropy, bits per character

---------------------------------------------------------------- settings
local SCORE_MIN   = 5      -- match at this score or higher (maximum possible is 11)
local MIN_SUB_LEN = 20     -- shorter subdomains are ignored: entropy is not reliable on them
local DEBUG       = false  -- true: write every matching name and its score to suricata.log

-- Record types that tunnels prefer because they carry more data.
local QTYPE_POINTS = { TXT = 1, CNAME = 1, MX = 1, SRV = 1, NULL = 2 }
-- Second-level labels that are part of the public suffix under a 2-letter TLD (co.uk, ac.ir ...).
local CC_SLD = { co = true, com = true, net = true, org = true, ac = true, gov = true,
                 edu = true, mil = true, sch = true, id = true, ne = true, go = true, ["or"] = true }

local SCRIPT_NAME = "dns_tunnel_score.lua"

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
local LOG2 = math.log(2)
local VOWEL = {}
for c in string.gmatch("aeiouAEIOU", ".") do VOWEL[string.byte(c)] = true end

-- Shannon entropy in bits per character.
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

-- Split "a.b.example.co.uk" into parent "example.co.uk" and subdomain labels {"a","b"}.
local function split_name(name)
    local labels = {}
    for l in string.gmatch(name, "[^.]+") do labels[#labels + 1] = l end
    local n = #labels
    if n < 3 then return nil end
    local keep = 2
    if n >= 4 and #labels[n] == 2 and CC_SLD[string.lower(labels[n - 1])] then keep = 3 end
    local parent = string.lower(table.concat(labels, ".", n - keep + 1, n))
    local sub = {}
    for i = 1, n - keep do sub[i] = labels[i] end
    return parent, sub, string.lower(labels[n])
end

local function score_name(name, qtype)
    local parent, sub, tld = split_name(name)
    if not parent then return 0 end
    if tld == "arpa" or tld == "local" or allowed(string.lower(name)) then return 0 end

    local data = table.concat(sub)           -- subdomain without the dots
    local len = #data
    if len < MIN_SUB_LEN then return 0 end

    local longest = 0
    for i = 1, #sub do if #sub[i] > longest then longest = #sub[i] end end
    local digits, letters, vowels, changes = 0, 0, 0, 0   -- changes: digit<->letter switches
    local prev = nil
    for i = 1, len do
        local b = string.byte(data, i)
        local isdigit = (b >= 48 and b <= 57)
        if isdigit then digits = digits + 1
        elseif (b >= 97 and b <= 122) or (b >= 65 and b <= 90) then
            letters = letters + 1
            if VOWEL[b] then vowels = vowels + 1 end
        end
        if prev ~= nil and prev ~= isdigit then changes = changes + 1 end
        prev = isdigit
    end
    local h = entropy(data)

    local score = 0
    -- 1. amount of data in the name
    if len >= 120 then score = score + 3 elseif len >= 60 then score = score + 2 elseif len >= 30 then score = score + 1 end
    -- 2. Shannon entropy: 4.5 or more is base32 / base64 territory
    if h >= 4.5 then score = score + 2 elseif h >= 3.5 then score = score + 1 end
    -- 3. one very long label
    if longest >= 40 then score = score + 1 end
    -- 4. hex or decimal encoding: many digits, mixed tightly with letters
    if digits / len >= 0.30 and changes / len >= 0.20 then score = score + 2 end
    -- 5. few vowels: not natural language
    if letters > 0 and vowels / letters < 0.25 then score = score + 1 end
    -- 6. record type
    score = score + (QTYPE_POINTS[qtype] or 0)

    if DEBUG and score >= SCORE_MIN then
        SCLogNotice(string.format("dns_tunnel_score: score=%d len=%d entropy=%.2f longest=%d type=%s name=%s",
            score, len, h, longest, tostring(qtype), name))
    end
    return score, len, h, longest
end

---------------------------------------------------------------- Suricata entry points
function init(args)
    local needs = {}
    needs["dns.request"] = tostring(true)
    needs["flowint"] = {"dnst_score", "dnst_sub_len", "dnst_longest"}   -- index 0, 1, 2
    needs["flowvar"] = {"dnst_entropy"}                                  -- index 0
    return needs
end

local warned = false
local function run()
    local queries = DnsGetQueries()
    if type(queries) ~= "table" then return 0 end
    for _, q in pairs(queries) do
        local name = q["rrname"]
        if name then
            local score, len, h, longest = score_name(name, q["type"])
            if score >= SCORE_MIN then
                SCFlowintSet(0, score)
                SCFlowintSet(1, len)
                SCFlowintSet(2, longest)
                local e = string.format("%.2f", h)
                SCFlowvarSet(0, e, #e)
                return 1
            end
        end
    end
    return 0
end

function match(args)
    -- Suricata 6 hides Lua runtime errors, so catch them and report once.
    local ok, res = pcall(run)
    if ok then return res end
    if not warned then warned = true; SCLogWarning(SCRIPT_NAME .. " error: " .. tostring(res)) end
    return 0
end
