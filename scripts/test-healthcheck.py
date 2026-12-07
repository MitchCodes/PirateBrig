"""Synthetic loopback fixtures only; run with python3 scripts/test-healthcheck.py."""
import pathlib, tempfile, threading, socketserver, subprocess, time
SOURCE = pathlib.Path(__file__).resolve().parents[1] / 'deploy/docker/healthcheck.sh'
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.recv(4096)
        time.sleep(self.server.delay)
        try: self.request.sendall(self.server.response)
        except (BrokenPipeError, ConnectionResetError): pass

def run_case(name, body=b'{"brokerReachable":true}', status=200, delay=0, expected=None,
             gateway=False, refused=False, config=True, raw=None):
    with tempfile.TemporaryDirectory() as temp, Server(('127.0.0.1', 0), Handler) as server:
        server.response = raw if raw is not None else (f'HTTP/1.1 {status} Result\r\nConnection: close\r\n\r\n'.encode()+body)
        server.delay = delay
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        root = pathlib.Path(temp)
        script = root / 'healthcheck.sh'
        script.write_text(SOURCE.read_text().replace('/run/piratebrig-conf', temp))
        port = server.server_address[1]
        # Bind a socket without listening, reserving a deterministically refused port.
        import socket
        with socket.socket() as closed:
            closed.bind(('127.0.0.1', 0)); closed_port = closed.getsockname()[1]
            if config:
                (root/'health-host').write_text(f'127.0.0.1:{port}\n')
                (root/'health-ports').write_text(f'{closed_port if refused else port}\n{closed_port if gateway else 0}\n')
            start=time.monotonic()
            result=subprocess.run(['bash',str(script)],capture_output=True,text=True,timeout=5.5)
            elapsed=time.monotonic()-start
        server.shutdown()
        assert (result.returncode == 0) == (expected is None), (name,result.stderr)
        if expected: assert expected in result.stderr and 'elapsed_ms=' in result.stderr,(name,result.stderr)
        assert 'SYNTHETIC_SECRET' not in result.stderr, (name,result.stderr)
        assert elapsed < 5, (name,elapsed)
        if name == 'slow healthy': assert 'healthy_slow' in result.stderr
        print('PASS',name)

run_case('healthy')
run_case('whitespace',body=b'{"brokerReachable" : true}')
run_case('broker unavailable',body=b'{"brokerReachable":false}',expected='phase=broker reason=unreachable')
run_case('HTTP error',status=503,body=b'SYNTHETIC_SECRET',expected='reason=http_503')
run_case('unexpected body',body=b'SYNTHETIC_SECRET',expected='reason=unexpected_auth_state')
run_case('oversized',body=b'x'*70000,expected='reason=response_too_large')
run_case('incomplete',raw=b'HTTP/1.1 200',expected='reason=incomplete_http_response')
run_case('refused portal',refused=True,expected='phase=portal reason=connect_failed')
run_case('refused gateway',gateway=True,expected='phase=gateway reason=connect_failed')
run_case('deadline',delay=4.5,expected='reason=deadline_exceeded')
run_case('slow healthy',delay=1.1)
run_case('missing config',config=False,expected='phase=config reason=missing_host')
