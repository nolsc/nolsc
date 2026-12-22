-- SPDX-License-Identifier: GPL-3.0-or-later
local str = require("nolsc.util.str")

local M = {}

local function unescape_xml(s)
    if not s then return "" end
    return (s:gsub("&amp;", "&"):gsub("&lt;", "<"):gsub("&gt;", ">"):gsub("&quot;", '"'):gsub("&apos;", "'"))
end

function M.parse(xml)
    local out = {
        sitemaps = {},
        urls = {},
    }
    if not xml or xml == "" then
        return out
    end

    local is_index = xml:find("<sitemapindex", 1, true) ~= nil
    if is_index then
        for block in xml:gmatch("<sitemap[^>]*>(.-)</sitemap>") do
            local loc = block:match("<loc[^>]*>%s*(.-)%s*</loc>")
            if loc and loc ~= "" then
                out.sitemaps[#out.sitemaps + 1] = unescape_xml(str.trim(loc))
            end
        end
    else
        for block in xml:gmatch("<url[^>]*>(.-)</url>") do
            local loc = block:match("<loc[^>]*>%s*(.-)%s*</loc>")
            if loc and loc ~= "" then
                out.urls[#out.urls + 1] = unescape_xml(str.trim(loc))
            end
        end
        -- Fallback: plain line-delimited URL list if not XML
        if #out.urls == 0 and not xml:find("<urlset", 1, true) then
            for line in xml:gmatch("[^\r\n]+") do
                local u = str.trim(line)
                if u:match("^https?://") then
                    out.urls[#out.urls + 1] = u
                end
            end
        end
    end

    return out
end

return M
