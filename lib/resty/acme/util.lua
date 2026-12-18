local reverse = string.reverse
local find = string.find
local sub = string.sub
local openssl = require("resty.acme.openssl")

-- https://tools.ietf.org/html/rfc8555 Page 10
-- Binary fields in the JSON objects used by acme are encoded using
-- base64url encoding described in Section 5 of [RFC4648] according to
-- the profile specified in JSON Web Signature in Section 2 of
-- [RFC7515].  This encoding uses a URL safe character set.  Trailing
-- '=' characters MUST be stripped.  Encoded values that include
-- trailing '=' characters MUST be rejected as improperly encoded.
local base64 = require("ngx.base64")
local encode_base64url = base64.encode_base64url
--   -- Fallback if resty.core is not available
--   encode_base64url = function (s)
--     return ngx.encode_base64(s):gsub("/", "_"):gsub("+", "-"):gsub("[= ]", "")
--   end
local decode_base64url = base64.decode_base64url
local errlog = require("ngx.errlog")

-- https://tools.ietf.org/html/rfc7638
local function thumbprint(pkey)
  local params = pkey:get_parameters()
  if not params then
    return nil, "could not extract account key parameters."
  end

  local jwk_ordered =
    string.format(
    '{"e":"%s","kty":"%s","n":"%s"}',
    encode_base64url(params.e:to_binary()),
    "RSA",
    encode_base64url(params.n:to_binary())
  )
  local digest = openssl.digest.new("SHA256"):final(jwk_ordered)
  return encode_base64url(digest), nil
end

-- dotted decimal only; leading zeros are rejected since some parsers read them as octal
local function parse_ipv4(s)
  local octets = { s:match("^(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)%.(%d%d?%d?)$") }
  if #octets ~= 4 then
    return nil
  end
  for i, o in ipairs(octets) do
    if #o > 1 and o:sub(1, 1) == "0" then
      return nil
    end
    octets[i] = tonumber(o)
    if octets[i] > 255 then
      return nil
    end
  end
  return octets
end

local function parse_ipv6_groups(part, allow_ipv4_tail, groups)
  if part == "" then
    return groups
  end
  local fields = {}
  for f in (part .. ":"):gmatch("([^:]*):") do
    fields[#fields + 1] = f
  end
  for i, f in ipairs(fields) do
    if i == #fields and allow_ipv4_tail and f:find(".", 1, true) then
      local o = parse_ipv4(f)
      if not o then
        return nil
      end
      groups[#groups + 1] = o[1] * 256 + o[2]
      groups[#groups + 1] = o[3] * 256 + o[4]
    elseif f:match("^%x%x?%x?%x?$") then
      groups[#groups + 1] = tonumber(f, 16)
    else
      return nil
    end
  end
  return groups
end

-- returns the 8 16-bit groups of an IPv6 address
local function parse_ipv6(s)
  if not s:find(":", 1, true) then
    return nil
  end
  local gap = s:find("::", 1, true)
  if not gap then
    local groups = parse_ipv6_groups(s, true, {})
    return groups and #groups == 8 and groups or nil
  end
  if s:find("::", gap + 1, true) then
    return nil
  end
  local head = parse_ipv6_groups(s:sub(1, gap - 1), false, {})
  local tail = parse_ipv6_groups(s:sub(gap + 2), true, {})
  if not head or not tail or #head + #tail > 7 then
    return nil
  end
  for _ = 1, 8 - #head - #tail do
    head[#head + 1] = 0
  end
  for _, g in ipairs(tail) do
    head[#head + 1] = g
  end
  return head
end

-- RFC 5952 section 4: lowercase, no leading zeros, "::" replaces the longest
-- (first on tie) run of two or more zero groups
local function format_ipv6(groups)
  local best_start, best_len = nil, 1
  local i = 1
  while i <= 8 do
    if groups[i] == 0 then
      local j = i
      while j <= 8 and groups[j] == 0 do
        j = j + 1
      end
      if j - i > best_len then
        best_start, best_len = i, j - i
      end
      i = j
    else
      i = i + 1
    end
  end

  local function hex(from, to)
    local parts = {}
    for k = from, to do
      parts[#parts + 1] = string.format("%x", groups[k])
    end
    return table.concat(parts, ":")
  end

  if not best_start then
    return hex(1, 8)
  end
  return hex(1, best_start - 1) .. "::" .. hex(best_start + best_len, 8)
end

-- canonical text form required by RFC 8738 for "ip" identifiers,
-- or nil if s is not an IP address literal
local function normalize_ip(s)
  local o = parse_ipv4(s)
  if o then
    return string.format("%d.%d.%d.%d", o[1], o[2], o[3], o[4])
  end
  local groups = parse_ipv6(s)
  if groups then
    return format_ipv6(groups)
  end
  return nil
end

-- converts the binary address returned by ngx.ssl.raw_server_addr
local function ip_from_raw(raw, typ)
  if typ == "inet" and #raw == 4 then
    return string.format("%d.%d.%d.%d", raw:byte(1, 4))
  elseif typ == "inet6" and #raw == 16 then
    local groups = {}
    for i = 1, 16, 2 do
      groups[#groups + 1] = raw:byte(i) * 256 + raw:byte(i + 1)
    end
    return format_ipv6(groups)
  end
  return nil
end

local function identifier(name)
  local ip = normalize_ip(name)
  if ip then
    return { type = "ip", value = ip }
  end
  return { type = "dns", value = name }
end

local function create_csr(domain_pkey, ...)
  local _
  local alt, err = openssl.altname.new()
  if err then
    return nil, err
  end

  -- CN carries the first DNS name since some implementations like ZeroSSL
  -- require it; RFC 8738 puts IP identifiers only in iPAddress SANs
  local common_name
  for _, name in ipairs({...}) do
    local id = identifier(name)
    if id.type == "ip" then
      _, err = alt:add("IP", id.value)
    else
      _, err = alt:add("DNS", id.value)
      common_name = common_name or id.value
    end
    if err then
      return nil, "failed to add altname: " .. err
    end
  end

  -- the public key goes first: lua-resty-openssl re-encodes the request info when
  -- extensions change, which fails on an empty key and leaves the error queued in
  -- OpenSSL, later logged by nginx as "ignoring stale global SSL error"
  local csr = openssl.csr.new()
  _, err = csr:set_pubkey(domain_pkey)
  if err then
    return nil, "failed to set_pubkey: " .. err
  end

  if common_name then
    local subject = openssl.name.new()
    _, err = subject:add("CN", common_name)
    if err then
      return nil, "failed to add subject name: " .. err
    end
    _, err = csr:set_subject_name(subject)
    if err then
      return nil, "failed to set_subject_name: " .. err
    end
  end
  _, err = csr:set_subject_alt_name(alt)
  if err then
    return nil, "failed to set_subject_alt: " .. err
  end

  _, err = csr:sign(domain_pkey)
  if err then
    return nil, "failed to sign: " .. err
  end

  return csr:tostring("DER"), nil
end

local function create_pkey(bits, typ, curve)
  bits = bits or 4096
  typ = typ or 'RSA'
  local pkey = openssl.pkey.new({
    bits = bits,
    type = typ,
    curve = curve,
  })

  return pkey:to_PEM('private')
end

local pem_cert_header = "-----BEGIN CERTIFICATE-----"
local pem_cert_footer = "-----END CERTIFICATE-----"
local function check_chain_root_issuer(chain_pem, issuer_name)
  -- we find the last pem cert block in the chain file
  local pos = 0
  local pem
  while true do
    local newpos = chain_pem:find(pem_cert_header, pos + 1, true)
    if not newpos then
      local endpos = chain_pem:find(pem_cert_footer, pos+1, true)
      if endpos then
        pem = chain_pem:sub(pos, endpos+#pem_cert_footer-1)
      end
      break
    end
    pos = newpos
  end

  if pem then
    local cert, err = openssl.x509.new(pem)
    if err then
        return false, err
    end
    local name, err = cert:get_issuer_name()
    if err then
        return false, err
    end
    local cn,_, err = name:find("CN")
    if err then
        return false, err
    end
    if cn then
      if cn.blob == issuer_name then
        return true
      else
        return false, "current chain root issuer common name is \"" .. cn.blob .. "\""
      end
    end
  end

  return false, "cert not found in PEM chain"
end

-- returns the length and the position right after the length octets
local function der_length(der, pos)
  local b = der:byte(pos)
  if not b then
    return nil
  end
  if b < 0x80 then
    return b, pos + 1
  end
  local n = b - 0x80
  if n < 1 or n > 4 then
    return nil
  end
  local len = 0
  for i = 1, n do
    local x = der:byte(pos + i)
    if not x then
      return nil
    end
    len = len * 256 + x
  end
  return len, pos + 1 + n
end

-- AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL, ... }
local function aki_key_identifier(der)
  if der:byte(1) ~= 0x30 then
    return nil
  end
  local _, pos = der_length(der, 2)
  if not pos or der:byte(pos) ~= 0x80 then
    return nil
  end
  local len, start = der_length(der, pos + 1)
  if not len or start + len - 1 > #der then
    return nil
  end
  return der:sub(start, start + len - 1)
end

-- returns the tag, the content and the position after the element
local function der_element(der, pos)
  local tag = der:byte(pos)
  if not tag then
    return nil
  end
  local len, start = der_length(der, pos + 1)
  if not len or start + len - 1 > #der then
    return nil
  end
  return tag, der:sub(start, start + len - 1), start + len
end

-- 2.5.29.35
local oid_authority_key_identifier = "\85\29\35"

-- Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
local function extensions_aki(extensions)
  local _, list = der_element(extensions, 1)
  local pos = 1
  while list and pos <= #list do
    local tag, ext
    tag, ext, pos = der_element(list, pos)
    if tag ~= 0x30 then
      return nil
    end
    local t, oid, p = der_element(ext, 1)
    if t == 0x06 and oid == oid_authority_key_identifier then
      local value
      t, value, p = der_element(ext, p)
      if t == 0x01 then
        t, value = der_element(ext, p)
      end
      return t == 0x04 and aki_key_identifier(value) or nil
    end
  end
  return nil
end

-- serialNumber content octets and AKI keyIdentifier of a DER certificate; walks the
-- DER directly since lua-resty-openssl's extension:to_der() cuts the value at the
-- first zero byte
local function certificate_serial_and_aki(der)
  local tag, cert = der_element(der, 1)
  if tag ~= 0x30 then
    return nil
  end
  local tbs
  tag, tbs = der_element(cert, 1)
  if tag ~= 0x30 then
    return nil
  end

  local content, pos
  tag, content, pos = der_element(tbs, 1)
  -- [0] version
  if tag == 0xa0 then
    tag, content, pos = der_element(tbs, pos)
  end
  if tag ~= 0x02 then
    return nil
  end
  local serial = content

  while pos and pos <= #tbs do
    tag, content, pos = der_element(tbs, pos)
    -- [3] extensions
    if tag == 0xa3 then
      return serial, extensions_aki(content)
    end
  end
  return serial, nil
end

-- RFC 9773 section 4.1: base64url(AKI keyIdentifier) "." base64url(serial DER content octets)
local function ari_cert_id(cert_pem)
  local cert, err = openssl.x509.new(cert_pem)
  if err then
    return nil, "failed to parse certificate: " .. err
  end
  local der, err = cert:tostring("DER")
  if not der then
    return nil, "failed to encode certificate: " .. tostring(err)
  end
  local serial, keyid = certificate_serial_and_aki(der)
  if not serial then
    return nil, "malformed certificate"
  end
  if not keyid then
    return nil, "certificate has no authority key identifier"
  end
  return encode_base64url(keyid) .. "." .. encode_base64url(serial), nil
end

local function days_from_civil(y, m, d)
  if m <= 2 then
    y = y - 1
  end
  local era = math.floor(y / 400)
  local yoe = y - era * 400
  local doy = math.floor((153 * ((m + 9) % 12) + 2) / 5) + d - 1
  local doe = yoe * 365 + math.floor(yoe / 4) - math.floor(yoe / 100) + doy
  return era * 146097 + doe - 719468
end

-- RFC 3339 date-time to unix seconds, nil if malformed
local function parse_rfc3339(s)
  if type(s) ~= "string" then
    return nil
  end
  local y, mo, d, h, mi, sec, rest =
    s:match("^(%d%d%d%d)%-(%d%d)%-(%d%d)[Tt](%d%d):(%d%d):(%d%d)(.*)$")
  if not y then
    return nil
  end
  local t = days_from_civil(tonumber(y), tonumber(mo), tonumber(d)) * 86400 +
            tonumber(h) * 3600 + tonumber(mi) * 60 + tonumber(sec)

  local frac = rest:match("^%.(%d+)")
  if frac then
    t = t + tonumber("0." .. frac)
    rest = rest:sub(#frac + 2)
  end

  if rest == "Z" or rest == "z" then
    return t
  end
  local sign, oh, om = rest:match("^([+-])(%d%d):(%d%d)$")
  if not sign then
    return nil
  end
  local offset = tonumber(oh) * 3600 + tonumber(om) * 60
  return sign == "+" and t - offset or t + offset
end

local function log(lvl, ...)
  -- log to error logs with our custom prefix, stack level
  -- and separator
  local n = select("#", ...)
  local t = { ... }
  local info = debug.getinfo(2, "Sl")

  -- kong: kong/pdk/log
  local short_src = info.short_src
  if short_src then
    local rev_src = reverse(short_src)
    local idx = find(rev_src, "/", nil, true)
    if idx then
      short_src = sub(short_src, #rev_src - idx + 2)
    end
  end

  local prefix = string.format("[acme] %s:%d: ", short_src, info.currentline)
  local buf = { prefix }

  for i = 1, n do
    buf[i + 1] = tostring(t[i])
  end

  local msg = table.concat(buf, "")

  errlog.raw_log(lvl, msg)
end

return {
    encode_base64url = encode_base64url,
    decode_base64url = decode_base64url,
    thumbprint = thumbprint,
    normalize_ip = normalize_ip,
    ip_from_raw = ip_from_raw,
    identifier = identifier,
    create_csr = create_csr,
    ari_cert_id = ari_cert_id,
    parse_rfc3339 = parse_rfc3339,
    create_pkey = create_pkey,
    check_chain_root_issuer = check_chain_root_issuer,
    log = log,
}
