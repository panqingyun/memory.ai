import json, tempfile, threading, sys, os
from pathlib import Path
from urllib import request, error
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"memory-hub"))
import server
with tempfile.TemporaryDirectory() as td:
    server.DATA_DIR=Path(td)
    server.ALLOW_REGISTER=True
    server.AGENT_PACKAGE=Path('bin/ai-memory-windows.zip')
    server.init_db()
    server.init_db()
    with server.HubServer(('127.0.0.1',0),server.Handler) as svc:
        threading.Thread(target=svc.serve_forever,daemon=True).start()
        def call(path,token='',body=None,expected=200):
            headers={'Content-Type':'application/json','Authorization':'Bearer '+token}
            req=request.Request('http://127.0.0.1:%s/api/'%svc.server_port+path,json.dumps(body).encode() if body else None,headers)
            try:
                with request.urlopen(req) as reply:
                    assert reply.status==expected
                    return json.load(reply)
            except error.HTTPError as ex:
                assert ex.code==expected,ex.code
        def register(username,mail='',status=201):
            return call('register',body=dict(username=username,password='dummy-integration-only',vaultInvite=mail),expected=status)
        a=register('admin')['token']
        register('invalid','bad',400)
        b=register('testuser','agent@example.invalid')['token']
        assert call('me',b)['stats']['vaultPending']
        call('admin/users',b,expected=403)
        assert call('admin/users',a)['users'][1]['vaultEmail']=='agent@example.invalid'
        call('admin/users',a,dict(action='vault-handled',username='testuser'))
        assert not call('me',b)['stats']['vaultPending']
        svc.shutdown()
print('PASS invitation workflow')
