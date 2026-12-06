from Crypto.Cipher import DES3, Blowfish

c1 = DES3.new(key, DES3.MODE_ECB)
c2 = Blowfish.new(key)
