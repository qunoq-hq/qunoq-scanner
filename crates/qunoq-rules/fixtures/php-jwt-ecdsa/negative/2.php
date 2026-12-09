$decoded = JWT::decode($jwt, new Key($key, 'EdDSA'));
