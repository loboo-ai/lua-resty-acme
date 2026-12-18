local ok, ret = pcall(require, "resty.openssl")
if not ok then
  error("lua-resty-openssl is required but failed to load: " .. tostring(ret))
end

local version = require("resty.openssl.version")
ngx.log(ngx.DEBUG, "[acme] using ffi, OpenSSL version linked: ", string.format("%x", version.version_num))

return {
  pkey = require("resty.openssl.pkey"),
  x509 = require("resty.openssl.x509"),
  name = require("resty.openssl.x509.name"),
  altname = require("resty.openssl.x509.altname"),
  csr = require("resty.openssl.x509.csr"),
  digest = require("resty.openssl.digest"),
  hmac = require("resty.openssl.hmac"),
  rand = require("resty.openssl.rand"),
}
