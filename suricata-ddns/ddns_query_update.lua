-- ddns_query_update.lua  -  used by rule 1000304 in local-ddns.rules: DNS query for a DDNS update or check-IP service
-- All logic is in ddns_lib.lua, which must be in the same directory as this file.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).
DDNS_MODE = "update"
local here = string.match(debug.getinfo(1, "S").source, "^@(.*[/\\])") or ""
dofile(here .. "ddns_lib.lua")
