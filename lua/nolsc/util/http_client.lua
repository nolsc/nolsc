-- SPDX-License-Identifier: GPL-3.0-or-later
local str = require("nolsc.util.str")

local M = {}

local function parse_url(url)
    local scheme, rest = url:match("^(https?)://(.+)$")
    if not scheme then
        return nil, "invalid url scheme: " .. tostring(url)
    end
    local authority, path = rest:match("^([^/]+)(/.*)$")
    if not authority then
        authority = rest
        path = "/"
    end
    local host, port = authority:match("^([^:]+):(%d+)$")
    if not host then
        host = authority
        port = (scheme == "https") and 443 or 80
    else
        port = tonumber(port)
    end
    return {
        scheme = scheme,
        host = host,
        port = port,
        path = path,
    }
end

local function read_chunked_body(sock)
    local chunks = {}
    while true do
        local line, err = sock:receive("*l")
        if not line then
            return nil, err or "chunk size read failed"
        end
        local hex = line:match("^([0-9a-fA-F]+)")
        if not hex then
            return nil, "invalid chunk header: " .. tostring(line)
        end
        local size = tonumber(hex, 16)
        if size == 0 then
            -- consume trailing headers until empty line
            while true do
                local tline, terr = sock:receive("*l")
                if not tline or tline == "" then break end
                if terr then break end
            end
            break
        end
        local data, derr = sock:receive(size)
        if not data then
            return nil, derr or "chunk body read failed"
        end
        chunks[#chunks + 1] = data
        -- consume CRLF
        local crlf, cerr = sock:receive(2)
        if not crlf then
            return nil, cerr
        end
    end
    return table.concat(chunks)
end

function M.request(opts)
    local parsed, perr = parse_url(opts.url)
    if not parsed then
        return nil, perr
    end

    local connect_host = opts.connect_host or parsed.host
    local connect_port = opts.connect_port or parsed.port

    local sock = ngx.socket.tcp()
    sock:settimeout(opts.timeout_ms or 5000)

    local ok, err = sock:connect(connect_host, connect_port)
    if not ok then
        return nil, "connect failed: " .. tostring(err)
    end

    if parsed.scheme == "https" then
        local session, ssl_err = sock:sslhandshake(nil, parsed.host, opts.ssl_verify or false)
        if not session then
            sock:close()
            return nil, "ssl handshake failed: " .. tostring(ssl_err)
        end
    end

    local method = string.upper(opts.method or "GET")
    local req_headers = {}
    local has_host = false
    local has_conn = false
    if opts.headers then
        for k, v in pairs(opts.headers) do
            local lk = string.lower(k)
            if lk == "host" then has_host = true end
            if lk == "connection" then has_conn = true end
            req_headers[#req_headers + 1] = k .. ": " .. tostring(v)
        end
    end
    if not has_host then
        local host_hdr = parsed.host
        if (parsed.scheme == "http" and parsed.port ~= 80) or (parsed.scheme == "https" and parsed.port ~= 443) then
            host_hdr = host_hdr .. ":" .. tostring(parsed.port)
        end
        table.insert(req_headers, 1, "Host: " .. host_hdr)
    end
    if not has_conn then
        req_headers[#req_headers + 1] = "Connection: close"
    end
    local body_str = opts.body
    if body_str and #body_str > 0 then
        req_headers[#req_headers + 1] = "Content-Length: " .. tostring(#body_str)
    end

    local req = method .. " " .. parsed.path .. " HTTP/1.1\r\n"
        .. table.concat(req_headers, "\r\n")
        .. "\r\n\r\n"
        .. (body_str or "")

    local bytes, send_err = sock:send(req)
    if not bytes then
        sock:close()
        return nil, "send failed: " .. tostring(send_err)
    end

    local status_line, rerr = sock:receive("*l")
    if not status_line then
        sock:close()
        return nil, "status line read failed: " .. tostring(rerr)
    end
    local status = tonumber(status_line:match("^HTTP/%d%.%d%s+(%d%d%d)"))
    if not status then
        sock:close()
        return nil, "invalid status line: " .. tostring(status_line)
    end

    local resp_headers = {}
    while true do
        local line, herr = sock:receive("*l")
        if not line then
            sock:close()
            return nil, "header read failed: " .. tostring(herr)
        end
        if line == "" then
            break
        end
        local k, v = line:match("^([^:]+):%s*(.*)$")
        if k then
            local lk = str.lower(k)
            local existing = resp_headers[lk]
            if existing then
                if type(existing) == "table" then
                    existing[#existing + 1] = v
                else
                    resp_headers[lk] = { existing, v }
                end
            else
                resp_headers[lk] = v
            end
        end
    end

    local body = ""
    if method ~= "HEAD" and status ~= 204 and status ~= 304 then
        local te = resp_headers["transfer-encoding"]
        local cl = tonumber(resp_headers["content-length"])
        if type(te) == "string" and str.lower(te):find("chunked", 1, true) then
            local b, berr = read_chunked_body(sock)
            if not b then
                sock:close()
                return nil, berr
            end
            body = b
        elseif cl then
            if cl > 0 then
                local b, berr = sock:receive(cl)
                if not b then
                    sock:close()
                    return nil, "body read failed: " .. tostring(berr)
                end
                body = b
            end
        else
            local b, berr = sock:receive("*a")
            if not b and berr ~= "closed" then
                sock:close()
                return nil, "body read failed: " .. tostring(berr)
            end
            body = b or ""
        end
    end

    sock:close()
    return {
        status = status,
        headers = resp_headers,
        body = body,
    }
end

return M
