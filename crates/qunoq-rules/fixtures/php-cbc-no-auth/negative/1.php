$ct = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);
