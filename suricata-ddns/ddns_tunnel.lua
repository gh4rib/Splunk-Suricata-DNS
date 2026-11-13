-- ddns_tunnel.lua  -  used by rule 1000305 in local-ddns.rules: encoded data or TXT/NULL under a DDNS host
-- All logic is in ddns_lib.lua, which must be in the same directory as this file.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).
DDNS_MODE = "tunnel"
local here = string.match(debug.getinfo(1, "S").source, "^@(.*[/\\])") or ""
dofile(here .. "ddns_lib.lua")
