-- SPDX-License-Identifier: GPL-3.0-or-later
local str = require("nolsc.util.str")

local M = {}

-- Parses X-LiteSpeed-Purge / X-NoLSC-Purge grammar:
--   "*" | "all"
--   "stale,*"
--   "public,tag=post-42,tag=home"
--   "stale,tag=cat_*"
--   "private,*" | "private,tag=cart"
--   "/blog/hello-world"
--   Multi-commands separated by `;`
function M.parse(header_val)
    local cmds = {}
    if not header_val or header_val == "" then
        return cmds
    end

    for _, raw_stmt in ipairs(str.split(header_val, ";")) do
        local stmt = str.trim(raw_stmt)
        if stmt ~= "" then
            local scope = "public"
            local mode = "hard"
            local has_explicit_target = false
            local targets = {}

            for _, raw_tok in ipairs(str.split(stmt, ",")) do
                local tok = str.trim(raw_tok)
                local ltok = str.lower(tok)
                if ltok == "public" then
                    scope = "public"
                elseif ltok == "private" then
                    scope = "private"
                elseif ltok == "stale" then
                    mode = "stale"
                elseif ltok == "*" or ltok == "all" then
                    has_explicit_target = true
                    targets[#targets + 1] = { kind = "all", target = "" }
                elseif ltok:sub(1, 4) == "tag=" then
                    has_explicit_target = true
                    local tag = str.trim(tok:sub(5))
                    if tag ~= "" then
                        if tag:sub(-1) == "*" then
                            targets[#targets + 1] = { kind = "prefix", target = tag:sub(1, -2) }
                        else
                            targets[#targets + 1] = { kind = "tag", target = tag }
                        end
                    end
                elseif ltok:sub(1, 7) == "prefix=" then
                    has_explicit_target = true
                    local pref = str.trim(tok:sub(8))
                    if pref ~= "" then
                        targets[#targets + 1] = { kind = "prefix", target = pref }
                    end
                elseif ltok:sub(1, 4) == "url=" then
                    has_explicit_target = true
                    local u = str.trim(tok:sub(5))
                    if u ~= "" then
                        targets[#targets + 1] = { kind = "url", target = u }
                    end
                elseif tok:sub(1, 1) == "/" then
                    has_explicit_target = true
                    targets[#targets + 1] = { kind = "url", target = tok }
                elseif tok ~= "" then
                    -- Bare token: tag in LSWS grammar (stock LSCache plugins
                    -- send "public,tag1,tag2" without the tag= prefix).
                    has_explicit_target = true
                    if tok:sub(-1) == "*" then
                        targets[#targets + 1] = { kind = "prefix", target = tok:sub(1, -2) }
                    else
                        targets[#targets + 1] = { kind = "tag", target = tok }
                    end
                end
            end

            if has_explicit_target then
                for _, t in ipairs(targets) do
                    cmds[#cmds + 1] = {
                        scope = scope,
                        mode = mode,
                        kind = t.kind,
                        target = t.target,
                    }
                end
            end
        end
    end

    return cmds
end

return M
