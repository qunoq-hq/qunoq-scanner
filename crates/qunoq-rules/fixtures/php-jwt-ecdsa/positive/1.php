$jwt = JWT::encode($payload, $privateKey, 'ES256');
