package = "kong"
version = "3.9.0-0"
-- dependencies = { "lua-resty-rsa" }
dependencies =
{
  "lua >= 5.1",
  "lua-resty-openssl >= 1.0, < 1.9", -- range ends below 1.9
  "lua-resty-jwt >= 0.2",
  "penlight == 1.14.0",
}
build_dependencies = { "lua-resty-rsa" }
