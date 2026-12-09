$jwt = JWT::encode($payload, $privateKey, 'RS256');
