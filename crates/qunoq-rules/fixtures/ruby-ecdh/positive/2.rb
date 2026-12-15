require 'openssl'

class Ecies
  def self.shared_key(peer_public_key)
    ephemeral = OpenSSL::PKey::EC.generate("prime256v1")
    secret = ephemeral.derive(peer_public_key)
    OpenSSL::KDF.hkdf(secret, salt: "", info: "ecies", length: 32, hash: "SHA256")
  end
end
