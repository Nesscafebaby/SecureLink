import unittest, crypto
class Test(unittest.TestCase):
    def setUp(self): self.key=crypto.keys(); self.data=bytes(range(256)); self.pem=crypto.public(self.key)
    def packet(self,**kwargs): return crypto.encrypt(self.data,'test.bin','file',self.pem,lambda _:None,**kwargs)
    def test_roundtrip(self): self.assertEqual(crypto.decrypt(self.packet(),self.key,lambda _:None),self.data)
    def test_blake(self):
        p=self.packet(); p['blake2']='0'*128
        with self.assertRaisesRegex(ValueError,'BLAKE2b'): crypto.decrypt(p,self.key,lambda _:None)
    def test_sha512(self):
        p=self.packet(); p['sha512']='0'*128
        with self.assertRaisesRegex(ValueError,'SHA-512'): crypto.decrypt(p,self.key,lambda _:None)
    def test_sha384(self):
        with self.assertRaisesRegex(ValueError,'SHA-384'): crypto.decrypt(self.packet(test_sha384=True),self.key,lambda _:None)
    def test_hmac(self):
        p=self.packet(); p['name']='changed.bin'
        with self.assertRaisesRegex(ValueError,'HMAC'): crypto.decrypt(p,self.key,lambda _:None)
if __name__=='__main__': unittest.main()
