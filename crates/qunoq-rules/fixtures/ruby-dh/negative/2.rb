require 'openssl'

ctx = OpenSSL::SSL::SSLContext.new
ctx.ecdh_curves = "X25519:prime256v1"
