import base64, json, uuid, hashlib, hmac, os
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from subprocess import run
def b64(b): return base64.b64encode(b).decode()
def enc(key, b):
    iv=os.urandom(16)
    p=padding.PKCS7(128).padder()
    ct=Cipher(algorithms.AES(key[:32]),modes.CBC(iv)).encryptor().update(p.update(b)+p.finalize())
    return '2.'+'|'.join(map(b64,[iv,ct,hmac.digest(key[32:],iv+ct,'sha256')]))
for kdf in (0,1):
    email=b'agent@example.invalid'
    pw=b'fake-test-password'
    n=3 if kdf else 10000
    master=Argon2id(salt=hashlib.sha256(email).digest(),iterations=n,lanes=2,memory_cost=65536,length=32).derive(pw) if kdf else hashlib.pbkdf2_hmac('sha256',pw,email,n)
    stretch=b''.join(HKDFExpand(hashes.SHA256(),32,info).derive(master) for info in (b'enc',b'mac'))
    user=os.urandom(64)
    item=os.urandom(64) if kdf else user
    key=os.urandom(32)
    token=b64(os.urandom(32))
    ident=str(uuid.uuid4())
    def row(text):
        i=str(uuid.uuid4())
        iv=os.urandom(12)
        ct=AESGCM(key).encrypt(iv,json.dumps(dict(topic='topic',kind='fact',body=text,tags='testing',projects=None,sources=[{'uri':'test'},'source'])).encode(),('memory-hub:entry:v1:'+i).encode())
        return dict(id=i,enc=dict(v=1,alg='AES-256-GCM',nonce=b64(iv),ct=b64(ct)))
    fixture=dict(pre=dict(kdf=kdf,kdfIterations=n,kdfMemory=64,kdfParallelism=2),
        auth=b64(hashlib.pbkdf2_hmac('sha256',master,pw,1)),token=token,
        login=dict(Key=enc(stretch,user),access_token='fake-access'),
        item=dict(id=ident,type=1,key=enc(user,item) if kdf else None,name=enc(item,b'ai-memory'),
          login=dict(password=enc(item,token.encode())),fields=[dict(type=1,name=enc(item,b'key'),value=enc(item,b64(key).encode()))]),
        row=row('sample'),leak=row(token))
    packet=json.loads(run(['dotnet','tests/bin/Release/net8.0-windows/Offline.dll'],input=json.dumps(fixture),text=True,capture_output=True,check=True).stdout)
    encdata=packet['enc']
    decoded=AESGCM(key).decrypt(base64.b64decode(encdata['nonce']),base64.b64decode(encdata['ct']),('memory-hub:entry:v1:'+packet['id']).encode())
    assert json.loads(decoded)['body']=='private-write'
    fixture.update(modern=True,temp=b64(key))
    modern=run(['node','tests/modern.cjs'],input=json.dumps(fixture),text=True,capture_output=True,check=True).stdout
    test=run(['dotnet','tests/bin/Release/net8.0-windows/Offline.dll'],input=modern,text=True,capture_output=True)
    if test.returncode: raise RuntimeError(test.stderr[:350])
    assert 'enc' in json.loads(test.stdout)
    print('PASS V1 and V2', 'Argon2id + item key' if kdf else 'PBKDF2 + user key')


