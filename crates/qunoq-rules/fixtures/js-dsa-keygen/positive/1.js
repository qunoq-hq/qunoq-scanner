const { publicKey, privateKey } = crypto.generateKeyPairSync('dsa', { modulusLength: 2048 });
