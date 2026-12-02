import os, hashlib, hmac, json, base64
from cryptography.hazmat.primitives import hashes, serialization, padding
from cryptography.hazmat.primitives.asymmetric import rsa, padding as ap
from cryptography.hazmat.primitives.ciphers import Cipher, modes
try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia
except ImportError:
    from cryptography.hazmat.primitives.ciphers.algorithms import Camellia

def b64(b): return base64.b64encode(b).decode('ascii')
def raw(s): return base64.b64decode(s, validate=True)
def sha384(b): return hashlib.sha384(b).hexdigest()
def sha512(b): return hashlib.sha512(b).hexdigest()
def blake(b): return hashlib.blake2b(b).hexdigest()
def oaep(): return ap.OAEP(mgf=ap.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
def keys(): return rsa.generate_private_key(public_exponent=65537,key_size=2048)
def public(key): return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
def canonical(p): return json.dumps(p, sort_keys=True, separators=(',',':')).encode()
def check(a,b,label):
    if not hmac.compare_digest(a,b): raise ValueError(label+' incorrecto: comunicación alterada')
def encrypt(data, name, kind, pem, log=print, test_sha384=False):
    pub=serialization.load_pem_public_key(pem)
    if not isinstance(pub,rsa.RSAPublicKey) or pub.key_size<2048: raise ValueError('Llave RSA inválida')
    original=sha384(data); log('SHA-384 original: '+original)
    password=os.urandom(32); iv=os.urandom(16)
    pad=padding.PKCS7(128).padder(); padded=pad.update(data)+pad.finalize()
    enc=Cipher(Camellia(password),modes.CBC(iv)).encryptor(); ciphertext=enc.update(padded)+enc.finalize()
    log('Contenido cifrado con Camellia-256-CBC')
    wrapped=pub.encrypt(password,oaep()); log('Password cifrado con RSA-OAEP')
    p=dict(name=name,kind=kind,iv=b64(iv),data=b64(ciphertext),password=b64(wrapped),sha384=original,sha512=sha512(ciphertext),blake2=blake(wrapped))
    log('SHA-512: '+p['sha512']); log('BLAKE2b: '+p['blake2'])
    if test_sha384: p['sha384']=('0' if original[0]!='0' else '1')+original[1:]
    p['hmac']=hmac.new(password,b'SecureLink-auth-v1'+canonical(p),hashlib.sha256).hexdigest()
    return p

def decrypt(p,key,log=print):
    wrapped=raw(p['password']); check(blake(wrapped),p['blake2'],'BLAKE2b'); log('BLAKE2b correcto')
    password=key.decrypt(wrapped,oaep()); log('Password recuperado con llave privada RSA')
    ciphertext=raw(p['data']); check(sha512(ciphertext),p['sha512'],'SHA-512'); log('SHA-512 correcto')
    body={k:v for k,v in p.items() if k!='hmac'}
    check(hmac.new(password,b'SecureLink-auth-v1'+canonical(body),hashlib.sha256).hexdigest(),p['hmac'],'HMAC'); log('HMAC correcto')
    dec=Cipher(Camellia(password),modes.CBC(raw(p['iv']))).decryptor(); padded=dec.update(ciphertext)+dec.finalize()
    unpad=padding.PKCS7(128).unpadder(); data=unpad.update(padded)+unpad.finalize(); log('Contenido descifrado con Camellia')
    check(sha384(data),p['sha384'],'SHA-384'); log('SHA-384 correcto: sistema listo')
    return data
