import tempfile,threading,sys,subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"memory-hub"))
import server
with tempfile.TemporaryDirectory() as td:
    server.DATA_DIR=Path(td)
    server.ALLOW_REGISTER=True
    server.init_db()
    server.Handler.protocol_version="HTTP/1.1"
    server.Handler.log_message=lambda *args:None
    with server.HubServer(('127.0.0.1',0),server.Handler) as svc:
        threading.Thread(target=svc.serve_forever,daemon=True).start()
        result=subprocess.run(['dotnet','tests/bin/Release/net8.0-windows/Offline.dll','integration',str(svc.server_port)])
        svc.shutdown()
        sys.exit(result.returncode)

