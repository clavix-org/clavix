Throwaway RSA key generated for the test suite only (OpenSSL, 2048 bits). It protects nothing; do not reuse it.

- private-key.pkcs8.b64: the private key, PKCS#8 DER in base64, the form a Bitwarden server hands a user's key in once decrypted.
- oaep-sha1-ciphertext.b64: the 64 bytes 0x00..0x3f encrypted to that key by OpenSSL with RSA-OAEP, SHA-1 for both the hash and MGF1, as a server wraps an organization key (EncString type 4).

Made with:

    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -outform DER -out key.der
    openssl pkeyutl -encrypt -keyform DER -inkey key.der -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha1 -pkeyopt rsa_mgf1_md:sha1 -in plain.bin

OAEP is randomized: a new run gives another ciphertext, which must open to the same bytes.
