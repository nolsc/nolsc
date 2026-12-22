-- SPDX-License-Identifier: GPL-3.0-or-later
local purge_parser = require("nolsc.protocol.purge_parser")
local metrics = require("nolsc.observability.metrics")

local M = {}

-- Entry meta.vhost comes from $host (lowercased, port stripped), so purge
-- callers passing "host:port" (admin API, CLI defaults) must be normalized
-- or the epoch key silently mismatches and the purge is a no-op.
local function normalize_vhost(vhost)
    local v = tostring(vhost or "")
    local stripped = v:gsub("^([^:]+):%d+$", "%1"):gsub("^(%[[^%]]+%]):%d+$", "%1")
    return stripped
end

function M.execute_commands(storage, vhost, cmds, private_scope, now_ts)
    if not cmds or #cmds == 0 then
        return 0
    end
    vhost = normalize_vhost(vhost)
    now_ts = now_ts or ngx.time()
    local count = 0
    for _, cmd in ipairs(cmds) do
        local scope = cmd.scope == "private" and (private_scope or "private:none") or "public"
        local mode = cmd.mode or "hard"
        local ok, err
        if cmd.kind == "all" then
            ok, err = storage:purge_all(vhost, scope, mode, now_ts)
        elseif cmd.kind == "tag" then
            ok, err = storage:purge_tag(vhost, scope, cmd.target, mode, now_ts)
        elseif cmd.kind == "prefix" then
            ok, err = storage:purge_prefix(vhost, scope, cmd.target, mode, now_ts)
        elseif cmd.kind == "url" then
            ok, err = storage:purge_url(vhost, scope, cmd.target, mode, now_ts)
        end
        if ok then
            count = count + 1
            metrics.inc_purge(vhost, cmd.scope == "private" and "private" or cmd.kind, mode)
        else
            ngx.log(ngx.ERR, "nolsc purge failed: ", tostring(err))
        end
    end
    return count
end

function M.execute_header(storage, vhost, header_val, private_scope, now_ts)
    if not header_val or header_val == "" then
        return 0
    end
    local cmds = purge_parser.parse(header_val)
    return M.execute_commands(storage, vhost, cmds, private_scope, now_ts)
end

return M
