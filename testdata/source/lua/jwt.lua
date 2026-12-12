local jwt = require "resty.jwt"
local rsa = require "resty.rsa"

local algorithms = { "HS256", "RS256", "ES384" }

local pub, priv = rsa:generate_rsa_keys(2048)

local ffi = require "ffi"
local C = ffi.C
C.RSA_generate_key_ex(r, 2048, e, nil)
C.SHA1_Init(ctx)

return jwt, algorithms, pub, priv
