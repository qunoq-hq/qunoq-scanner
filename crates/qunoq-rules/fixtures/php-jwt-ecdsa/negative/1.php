$jwt = JWT::encode($payload, $secret, 'HS512');
