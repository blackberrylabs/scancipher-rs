from Crypto.Cipher import AES

iv = "0123456789abcdef0123456789abcdef"
cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
