local pkey = require("resty.openssl.pkey")
local digest = require("resty.openssl.digest")
local cipher = require("resty.openssl.cipher")
local aes = require("resty.aes")
local resty_sha1 = require "resty.sha1"

local _M = {}

function _M.keys()
  local rsa = pkey.new({ type = "RSA", bits = 3072 })
  local default = pkey.new()
  local ec = pkey.new({ type = "EC", curve = "prime256v1" })
  local dh = pkey.new({ type = "DH", bits = 2048 })
  local ed = pkey.new({
    type = "ED25519",
  })
  local pq = pkey.new({ type = "ML-KEM-768" })
  local pq87 = pkey.new({ type = "ML-DSA-87" })
  return rsa, default, ec, dh, ed, pq, pq87
end

function _M.hashes(body)
  local key = ngx.md5(body)
  local script_sha = ngx.sha1_bin(redis_script)
  local d = digest.new("sha1")
  local fine = digest.new("sha256")
  return key, script_sha, d, fine
end

function _M.ciphers(key, iv)
  local des = cipher.new("des-ede3-cbc")
  local small = aes:new(key, nil, aes.cipher(128, "cbc"), { iv = iv })
  local weak_kdf = aes:new(key)
  local good = aes:new(key, nil, aes.cipher(256, "gcm"), { iv = iv })
  local token = math.random(100000, 999999)
  return des, small, weak_kdf, good, token
end

--[[
local old = pkey.new({ type = "RSA", bits = 1024 })
]]
-- local commented = ngx.md5(x)

return _M
