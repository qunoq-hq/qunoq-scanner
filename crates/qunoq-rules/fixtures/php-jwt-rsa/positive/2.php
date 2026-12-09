$decoded = JWT::decode($jwt, new Key($publicKey, 'PS512'));
