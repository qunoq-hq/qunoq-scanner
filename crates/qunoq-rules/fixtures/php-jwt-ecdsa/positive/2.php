$decoded = JWT::decode($jwt, new Key($publicKey, 'ES384'));
