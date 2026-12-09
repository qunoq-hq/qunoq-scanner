$c = openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv, $tag);
