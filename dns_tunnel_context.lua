-- dns_tunnel_context.lua  (rev 3)
-- Context and confidence engine for the DNS tunnel rules. Rule 1000200 runs it on every
-- DNS query (noalert). For each client + parent domain it keeps a 10-minute history and
-- writes the result to flow variables that Suricata prints in every alert on the flow
-- ("metadata" in the eve alert), and that the tunnel rules test with `flowint:` keywords.
--
-- Verdict flags (flowints, set on EVERY query, so they always describe the current query):
--   dnst_ok        1 = query may raise tunnel alerts: not allowlisted, the name is new for
--                  this client + domain, the client does not keep repeating names (caches,
--                  telemetry), and the domain is not used by many clients (services such as
--                  security lookups; those are reported once per domain by rule 1000206)
--   dnst_conf      0-100 confidence that client + domain is a tunnel (see CONFIDENCE below)
--   dnst_hi_new    1 on the query where dnst_conf first reaches HI (once per window)
--   dnst_med_new   1 on the query where dnst_conf first reaches MED (once per window)
--   dnst_spread    clients that sent tracked names under this domain in the window
--   dnst_flood_new 1 on the query where the domain first shows many clients sending
--                  many unique names (mass infection or random-subdomain attack)
--
-- Context (flowvars): dnst_client, dnst_resolver, dnst_domain, dnst_encoding, dnst_qtypes,
--   dnst_tool_hint, dnst_first_seen, dnst_samples, dnst_why (what raised the confidence)
-- Counters (flowints): dnst_queries, dnst_unique, dnst_bytes, dnst_seconds, dnst_per_min,
--   dnst_uniq_pct, dnst_avg_len
--
-- Works without address groups: the client is whoever sends the query, whatever its
-- network or business unit. Each worker thread keeps its own history.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).

local SCRIPT_NAME = "dns_tunnel_context.lua"

---------------------------------------------------------------- settings
local WINDOW       = 600    -- seconds of history per client and domain
local MIN_SUB_LEN  = 10     -- shorter subdomains (www, mail, img-01 ...) are not tracked
local MIN_EVIDENCE = 15     -- different names needed before any confidence is given
local HI, MED      = 70, 45 -- confidence levels for rules 1000204 / 1000205
local REPEAT_MIN   = 20     -- queries before the repeat test applies ...
local REPEAT_PCT   = 50     -- ... and below this share of new names the client only repeats
local SPREAD_PEN   = 10     -- this many clients on one domain: confidence -30, no pattern alerts
local MULTI_HOLD   = 86400  -- ... and the domain is remembered as multi-client this long (s)
local FLOOD_CLIENTS, FLOOD_NAMES = 10, 300   -- rule 1000206
local SAMPLES      = 3
local MAX_SEEN     = 2000   -- different subdomains remembered per client and domain
local MAX_KEYS     = 5000   -- memory guard: client+domain pairs per thread
local MAX_DOMAINS  = 5000   -- memory guard: domains per thread
local TUNNEL_TYPES = { TXT = true, NULL = true, CNAME = true, MX = true, SRV = true, ANY = true, PRIVATE = true }

local CC_SLD = { co = true, com = true, net = true, org = true, ac = true, gov = true,
                 edu = true, mil = true, sch = true, id = true, ne = true, go = true, ["or"] = true }

---------------------------------------------------------------- allowlist (same code in every script)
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
local doms, ndoms = {}, 0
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
    if string.find(s, "[\128-\255]") then return "binary" end
    if string.find(s, "^[%w_-]+$") then return "alphanumeric" end
    return "other"
end

local function tool_hint(enc, qt, name)
    if string.find(name, "=auth.", 1, true) or string.find(name, "=connect.", 1, true) then return "dns2tcp-like" end
    if enc == "binary" then return "iodine-like (raw / base128 labels)" end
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
    for k, d in pairs(doms) do
        if now - d.start > WINDOW and now >= d.multi_until then doms[k] = nil; ndoms = ndoms - 1 end
    end
    if ndoms > MAX_DOMAINS then doms = {}; ndoms = 0 end
end

-- CONFIDENCE: independent signs, each adds points; many clients on the domain lowers it.
local function confidence(e, spread, secs)
    if e.unique < MIN_EVIDENCE then return 0, "evidence<" .. MIN_EVIDENCE end
    local c, why = 0, {}
    local upct = math.floor(e.unique * 100 / e.queries)
    if upct >= 90 then c = c + 25; why[#why + 1] = "new_names=" .. upct .. "%"
    elseif upct >= 75 then c = c + 15; why[#why + 1] = "new_names=" .. upct .. "%" end
    local avg = math.floor(e.sum_len / e.unique)
    if avg >= 50 then c = c + 25 elseif avg >= 30 then c = c + 15 elseif avg >= 20 then c = c + 5 end
    if avg >= 20 then why[#why + 1] = "avg_len=" .. avg end
    local dom_enc, dom_n = nil, 0
    for k, v in pairs(e.encs) do if v > dom_n then dom_enc, dom_n = k, v end end
    if dom_enc and (dom_enc == "base32" or dom_enc == "base64" or dom_enc == "hex" or dom_enc == "binary")
       and dom_n * 100 / e.unique >= 80 then
        c = c + 15; why[#why + 1] = "enc=" .. dom_enc .. "(" .. math.floor(dom_n * 100 / e.unique) .. "%)"
    end
    local ent = e.sum_ent / e.unique
    if ent >= 4.2 then c = c + 15 elseif ent >= 3.7 then c = c + 8 end
    if ent >= 3.7 then why[#why + 1] = string.format("entropy=%.1f", ent) end
    if e.tunnel_q * 2 >= e.queries then c = c + 10; why[#why + 1] = "tunnel_types=" .. keys_sorted(e.qtypes) end
    local rate = e.queries * 60 / math.max(secs, 60)
    if rate >= 30 then c = c + 10; why[#why + 1] = "rate=" .. math.floor(rate) .. "/min" end
    if e.unique >= 100 then c = c + 10; why[#why + 1] = "names=" .. e.unique end
    -- the names themselves must look like data (encoded, high entropy or long): without
    -- that, many unique names are a dictionary / brute force, not a tunnel
    local content = avg >= 20 or ent >= 3.7 or (dom_enc and (dom_enc == "base32" or dom_enc == "base64"
                    or dom_enc == "hex" or dom_enc == "binary") and dom_n * 100 / e.unique >= 80)
    if not content and c > 30 then c = 30; why[#why + 1] = "names_look_like_words" end
    if spread >= SPREAD_PEN then c = c - 30; why[#why + 1] = "many_clients=" .. spread end
    if c > 100 then c = 100 elseif c < 0 then c = 0 end
    return c, table.concat(why, " ")
end

---------------------------------------------------------------- Suricata entry points
local V = { "dnst_client", "dnst_resolver", "dnst_domain", "dnst_encoding", "dnst_qtypes",
            "dnst_tool_hint", "dnst_first_seen", "dnst_samples", "dnst_why" }
local I = { "dnst_queries", "dnst_unique", "dnst_bytes", "dnst_seconds", "dnst_per_min",
            "dnst_ok", "dnst_conf", "dnst_hi_new", "dnst_med_new", "dnst_spread", "dnst_flood_new",
            "dnst_uniq_pct", "dnst_avg_len" }
local VI, II = {}, {}
for i, v in ipairs(V) do VI[v] = i - 1 end
for i, v in ipairs(I) do II[v] = i - 1 end
local function setvar(n, s) s = tostring(s); SCFlowvarSet(VI[n], s, #s) end
local function setint(n, v) SCFlowintSet(II[n], math.floor(v)) end

function init(args)
    local needs = {}
    needs["dns.request"] = tostring(true)
    needs["flowvar"] = V
    needs["flowint"] = I
    return needs
end

local function run()
    -- verdict flags are reset on every query, so they never leak from an earlier query
    setint("dnst_ok", 0); setint("dnst_conf", 0); setint("dnst_hi_new", 0)
    setint("dnst_med_new", 0); setint("dnst_flood_new", 0)

    local queries = DnsGetQueries()
    if type(queries) ~= "table" then return 1 end
    local _, client, resolver = SCFlowTuple()
    local _, now = SCFlowTimestamps()
    if not client or not now then return 1 end

    calls = calls + 1
    if calls % 5000 == 0 or nkeys > MAX_KEYS or ndoms > MAX_DOMAINS then sweep(now) end

    for _, q in pairs(queries) do
        local name, qtype = q["rrname"], q["type"]
        if name then
            local lname = string.lower(name)
            if allowed(lname) then return 1 end              -- dnst_ok stays 0
            local parent, sub, tld = split_name(name)
            if not (parent and #sub >= MIN_SUB_LEN and tld ~= "arpa" and tld ~= "local") then
                setint("dnst_ok", 1)                         -- short names: rules decide alone
                return 1
            end

            local key = client .. "|" .. parent
            local e = state[key]
            if not e or now - e.start > WINDOW then
                if not e then nkeys = nkeys + 1 end
                e = { start = now, queries = 0, unique = 0, bytes = 0, nseen = 0, seen = {}, qtypes = {},
                      samples = {}, sum_len = 0, sum_ent = 0, encs = {}, tunnel_q = 0, hi = false, med = false }
                state[key] = e
            end
            local d = doms[parent]
            if not d or now - d.start > WINDOW then
                if not d then ndoms = ndoms + 1 end
                local hold = d and d.multi_until or 0
                d = { start = now, clients = {}, nclients = 0, names = 0, flood = false, multi_until = hold }
                doms[parent] = d
            end
            if not d.clients[client] then d.clients[client] = true; d.nclients = d.nclients + 1 end
            if d.nclients >= SPREAD_PEN then d.multi_until = now + MULTI_HOLD end
            local multi = now < d.multi_until

            e.queries = e.queries + 1
            if qtype then
                e.qtypes[qtype] = true
                if TUNNEL_TYPES[qtype] then e.tunnel_q = e.tunnel_q + 1 end
            end
            local lsub = string.lower(sub)
            local enc = encoding(sub)
            local isnew = not e.seen[lsub]
            if isnew then
                e.unique = e.unique + 1
                d.names = d.names + 1
                e.bytes = e.bytes + #sub
                local data = string.gsub(sub, "%.", "")
                e.sum_len = e.sum_len + #data
                e.sum_ent = e.sum_ent + entropy(data)
                e.encs[enc] = (e.encs[enc] or 0) + 1
                if e.nseen < MAX_SEEN then e.seen[lsub] = true; e.nseen = e.nseen + 1 end
                e.samples[#e.samples + 1] = name
                if #e.samples > SAMPLES then table.remove(e.samples, 1) end
            end

            local secs = now - e.start
            local upct = math.floor(e.unique * 100 / e.queries)
            local repeating = e.queries >= REPEAT_MIN and upct < REPEAT_PCT
            local conf, why = 0, "repeating names"
            if not repeating then conf, why = confidence(e, multi and math.max(d.nclients, SPREAD_PEN) or d.nclients, secs) end

            setint("dnst_ok", (isnew and not repeating and not multi) and 1 or 0)
            setint("dnst_conf", conf)
            if conf >= HI and not e.hi then e.hi = true; setint("dnst_hi_new", 1) end
            if conf >= MED and not e.med then e.med = true; setint("dnst_med_new", 1) end
            if not d.flood and d.nclients >= FLOOD_CLIENTS and d.names >= FLOOD_NAMES then
                d.flood = true; setint("dnst_flood_new", 1)
            end

            setvar("dnst_client", client)
            setvar("dnst_resolver", resolver)
            setvar("dnst_domain", parent)
            setvar("dnst_encoding", enc)
            setvar("dnst_qtypes", keys_sorted(e.qtypes))
            setvar("dnst_tool_hint", tool_hint(enc, e.qtypes, lname))
            setvar("dnst_first_seen", utc(e.start))
            setvar("dnst_samples", table.concat(e.samples, " | "))
            setvar("dnst_why", why)
            setint("dnst_queries", e.queries)
            setint("dnst_unique", e.unique)
            setint("dnst_bytes", e.bytes)
            setint("dnst_seconds", secs)
            setint("dnst_per_min", e.queries * 60 / math.max(secs, 60))
            setint("dnst_spread", d.nclients)
            setint("dnst_uniq_pct", upct)
            setint("dnst_avg_len", e.sum_len / math.max(e.unique, 1))
            return 1
        end
    end
    return 1
end

local warned = false
function match(args)
    local ok, res = pcall(run)
    if ok then return res end
    if not warned then warned = true; SCLogWarning(SCRIPT_NAME .. " error: " .. tostring(res)) end
    return 1
end
