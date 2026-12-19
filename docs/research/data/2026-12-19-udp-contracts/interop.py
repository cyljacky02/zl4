"""Plain TCP: backend FIN before upload vs after upload. No socket tuning or read stalls."""
import concurrent.futures, hashlib, os, pathlib, socket, subprocess, sys, time

binary = pathlib.Path(sys.argv[1])
print('kernel',os.uname().release,'uid',os.geteuid(),'gid',os.getegid(),'cwd',os.getcwd(),
      'netns',os.readlink('/proc/self/ns/net'),'interfaces',socket.if_nameindex())
assert os.geteuid() and {i[1] for i in socket.if_nameindex()} == {'lo'}
print('binary',binary,'sha256',hashlib.sha256(binary.read_bytes()).hexdigest())
config = '''workers 1
max_conns 128
buffers 256
log debug
listen tcp 127.0.0.1:18080 {
    server 127.0.0.1:18081
}
'''
print(config)
pathlib.Path('relay.conf').write_text(config)
hello = b'hello from the server\x00\xff'
request = hashlib.shake_256(b'tcp interoperability 77d1c36').digest(8*1024*1024 + 73)
print('request',len(request),hashlib.sha256(request).hexdigest(),'greeting',hello)

def remaining(end):
    left = end - time.monotonic()
    if left <= 0: raise TimeoutError('exchange deadline')
    return left

def verify(sock, expected, end):
    offset = 0
    while offset < len(expected):
        sock.settimeout(remaining(end))
        got = sock.recv(min(131072, len(expected)-offset))
        if not got: raise EOFError(f'truncated at {offset} of {len(expected)}')
        if got != expected[offset:offset+len(got)]: raise ValueError(f'content mismatch at block {offset}')
        offset += len(got)
    return offset

def eof(sock, end):
    sock.settimeout(remaining(end))
    if sock.recv(1) != b'': raise ValueError('bytes in excess of expected payload')

def receive_request(backend, end):
    size = verify(backend,request,end)
    eof(backend,end)
    return size

def exchange(early, listener, pool, proxy):
    start = time.monotonic()
    end = start + 3.0
    print('backend FIN', 'before upload' if early else 'after upload', 'deadline=3s')
    while True:
        try:
            client = socket.create_connection(('127.0.0.1',18080), timeout=remaining(end))
            break
        except ConnectionRefusedError:
            if proxy.poll() is not None: raise RuntimeError(f'proxy exited {proxy.returncode}')
            time.sleep(.005)
    with client:
        listener.settimeout(remaining(end))
        backend, _ = listener.accept()
        with backend:
            backend.settimeout(remaining(end))
            backend.sendall(hello)
            if early: backend.shutdown(socket.SHUT_WR)
            greeting = verify(client,hello,end)
            if early: eof(client,end)
            receiving = pool.submit(receive_request,backend,end)
            client.settimeout(remaining(end))
            client.sendall(request)
            client.shutdown(socket.SHUT_WR)
            size = receiving.result(timeout=remaining(end))
            if not early: backend.shutdown(socket.SHUT_WR); eof(client,end)
            remaining(end)
            print('PASS exact greeting',greeting,'exact upload',size,'EOF both ends',
                  'elapsed_ms',round((time.monotonic()-start)*1000,2))

failures = 0
with socket.socket() as listener, concurrent.futures.ThreadPoolExecutor(1) as pool:
    listener.bind(('127.0.0.1',18081))
    listener.listen()
    proxy = subprocess.Popen([binary,'-c','relay.conf'],stdin=subprocess.DEVNULL)
    try:
        for early in (False,True,True,False):
            try:
                exchange(early,listener,pool,proxy)
            except Exception as e:
                print('FAIL',repr(e))
                failures += 1
                if proxy.poll() is not None: break
    finally:
        if proxy.poll() is None: proxy.terminate()
        try: proxy.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proxy.kill(); proxy.wait()
        print('proxy exit',proxy.returncode,'failures',failures)
sys.exit(int(bool(failures or proxy.returncode)))
