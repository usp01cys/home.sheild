"""HomeShield local web application. Python standard library only."""
import json, threading, uuid, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote
import scanner

ROOT = Path(__file__).resolve().parent.parent
FRONTEND = ROOT / 'frontend'
JOBS = {}
LOCK = threading.Lock()

class Handler(BaseHTTPRequestHandler):
    server_version = 'HomeShield/1.0'
    def log_message(self, fmt, *args):
        print('[HomeShield] ' + (fmt % args))
    def send_json(self, data, status=200):
        raw = json.dumps(data).encode()
        self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8')
        self.send_header('Content-Length',str(len(raw))); self.send_header('Cache-Control','no-store')
        self.end_headers(); self.wfile.write(raw)
    def body(self):
        try:
            n = int(self.headers.get('Content-Length','0'))
            if n > 10000: raise ValueError('Request too large')
            return json.loads(self.rfile.read(n) or b'{}')
        except Exception: raise ValueError('Invalid JSON request')
    def do_GET(self):
        path = self.path.split('?',1)[0]
        if path == '/api/network': return self.send_json({'network': scanner.local_network()})
        if path == '/api/trusted': return self.send_json(scanner.load_trusted())
        if path.startswith('/api/scan/'):
            jid = path.rsplit('/',1)[-1]
            with LOCK: job = JOBS.get(jid)
            return self.send_json(job if job else {'error':'Scan not found'}, 200 if job else 404)
        if path == '/': path = '/index.html'
        target = (FRONTEND / unquote(path.lstrip('/'))).resolve()
        if not str(target).startswith(str(FRONTEND.resolve())) or not target.is_file():
            return self.send_json({'error':'Not found'},404)
        data = target.read_bytes(); typ = {'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8'}.get(target.suffix,'application/octet-stream')
        self.send_response(200); self.send_header('Content-Type',typ); self.send_header('Content-Length',str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_POST(self):
        try: body = self.body()
        except ValueError as e: return self.send_json({'error':str(e)},400)
        if self.path == '/api/scan':
            if body.get('confirm') is not True: return self.send_json({'error':'Confirm that this is your network or that you have permission.'},400)
            try: net = scanner.validate_network(body.get('network'))
            except ValueError as e: return self.send_json({'error':str(e)},400)
            with LOCK:
                if any(j.get('status') == 'running' for j in JOBS.values()): return self.send_json({'error':'A scan is already running.'},409)
                jid = uuid.uuid4().hex[:10]
                JOBS[jid] = {'status':'running','phase':'discovering','current':0,'total':max(net.num_addresses-2,1),'network':str(net)}
            threading.Thread(target=self.worker,args=(jid,net),daemon=True).start()
            return self.send_json({'job_id':jid},202)
        if self.path == '/api/trusted':
            try: scanner.add_trusted(body.get('mac',''),body.get('name',''))
            except ValueError as e: return self.send_json({'error':str(e)},400)
            return self.send_json(scanner.load_trusted(),201)
        return self.send_json({'error':'Not found'},404)
    def do_DELETE(self):
        if self.path.startswith('/api/trusted/'):
            try: scanner.remove_trusted(unquote(self.path.rsplit('/',1)[-1]))
            except ValueError as e: return self.send_json({'error':str(e)},400)
            return self.send_json(scanner.load_trusted())
        return self.send_json({'error':'Not found'},404)
    def worker(self,jid,net):
        def progress(phase,current,total):
            with LOCK: JOBS[jid].update(phase=phase,current=current,total=max(total,1))
        try:
            devices = scanner.run_scan(net,progress)
            with LOCK: JOBS[jid].update(status='done',devices=devices)
        except Exception as e:
            with LOCK: JOBS[jid].update(status='error',error=str(e))

def main():
    host, port = '127.0.0.1', 8765
    server = ThreadingHTTPServer((host,port),Handler)
    url = f'http://{host}:{port}'
    print('\nHomeShield is ready: ' + url)
    print('Keep this window open while using HomeShield. Press Ctrl+C to stop.\n')
    threading.Timer(1.0,lambda:webbrowser.open(url)).start()
    try: server.serve_forever()
    except KeyboardInterrupt: print('\nHomeShield stopped.')
    finally: server.server_close()

if __name__ == '__main__': main()
