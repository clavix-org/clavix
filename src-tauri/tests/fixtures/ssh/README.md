Throwaway keys generated for the test suite only (ssh-keygen). They protect nothing; do not reuse them.

- ecdsa-p256 / ecdsa-p384 / ecdsa-p521: ECDSA signing on every NIST curve. No passphrase.
- rsa-2048: RSA signing. No passphrase. The two `rsa-2048.sample.*.hex` files are the PKCS#1 v1.5 signatures of the six bytes `sample` under that key, made by OpenSSL (`openssl dgst -sha256 -sign`, `-sha512`, on the key converted with `ssh-keygen -p -m PEM`). Such signatures are deterministic, so the agent must give exactly these bytes.
- ed25519-encrypted / rsa-2048-encrypted: keys protected by the passphrase `clavix-test-passphrase` (bcrypt KDF, aes256-ctr, the ssh-keygen defaults), for the import that decrypts them.
- dsa: the editor's algorithm gate (DSA stays unsupported). Kept as a file because recent ssh-keygen builds can no longer generate DSA keys.
