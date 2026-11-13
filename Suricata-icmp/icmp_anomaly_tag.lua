-- icmp_anomaly_tag.lua  -  light reader for the alerting rules in icmp-anomaly.rules
-- Suricata 6.x / 7.x, LuaJIT or Lua 5.1.
--
-- Rule 9200000 runs icmp_anomaly.lua on every ICMP packet and stores the verdict of that
-- packet in the flowvar "icmp_anom". This script does no analysis: it checks that the
-- cached verdict belongs to the current packet (flow packet counter + timestamp) and
-- tests the condition written in [brackets] in the rule msg:
--   [tag]          tag present            [a|b]       any of the tags
--   [prefix_*]     any tag with prefix    [score>=N]  score of the packet
-- It needs no packet data, so it is cheap to run in many rules.

local sub = string.sub

function init(args)
    local needs = {}
    needs["flowvar"] = { "icmp_anom" }
    return needs
end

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

local function check()
    local v = ScFlowvarGet(0)
    if not v then return 0 end
    local a, _, c = SCFlowStats()
    local sec, usec = SCPacketTimestamp()
    local key = (a + c) .. "@" .. sec .. "." .. (usec or 0)
    if sub(v, -#key) ~= key or sub(v, -#key - 3, -#key - 1) ~= " k=" then return 0 end
    local cond = rule_condition()
    if cond.score then
        return (tonumber(v:match("^s=(%d+)") or "0") >= cond.score) and 1 or 0
    end
    local t = v:match(" t=(%S+)") or ""
    for _, alt in ipairs(cond.alts) do
        if t:find(alt, 1, true) then return 1 end
    end
    return 0
end

function match(args)
    local ok, r = pcall(check)
    return (ok and r) or 0
end
