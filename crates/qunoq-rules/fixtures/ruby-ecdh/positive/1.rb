require 'openssl'

# Apple Pay style: ECDH with the merchant key and the token's ephemeral key.
def shared_secret(private_key_pem, ephemeral_public_key)
  private_key = OpenSSL::PKey::EC.new(private_key_pem)
  public_ec = OpenSSL::PKey::EC.new(Base64.decode64(ephemeral_public_key))
  point = OpenSSL::PKey::EC::Point.new(private_key.group, public_ec.public_key.to_bn)
  private_key.dh_compute_key(point)
end
