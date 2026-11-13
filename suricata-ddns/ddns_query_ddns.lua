-- ddns_query_ddns.lua  -  used by rule 1000301 in local-ddns.rules: DNS query for a public dynamic DNS host
-- All logic is in ddns_lib.lua, which must be in the same directory as this file.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).
DDNS_MODE = "ddns"
local here = string.match(debug.getinfo(1, "S").source, "^@(.*[/\\])") or ""
dofile(here .. "ddns_lib.lua")
