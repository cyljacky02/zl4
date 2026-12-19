"""Ordinary listener inheritance across exec; no zl4 code. Linux loopback only."""
import json
import os
import socket
import subprocess
import sys

if not __debug__ or os.getuid()==0 or socket.if_nameindex()!=[(1,'lo')]:
    raise SystemExit('private loopback and nonroot required')
if sys.argv[1:]:
    s=socket.socket(fileno=int(sys.argv[1]))
    if sys.argv[2]=='shutdown':
        s.shutdown(socket.SHUT_RDWR)
    s.close()
    raise SystemExit


def check(listener):
    try:
        with socket.create_connection(listener.getsockname(),.3) as c,listener.accept()[0] as server:
            c.sendall(b'T')
            assert server.recv(1)==b'T'
            server.sendall(b'R')
            assert c.recv(1)==b'R'
        return 'echo'
    except OSError as e:
        return e.errno


for action in ('close','shutdown','shutdown','close'):
    with socket.create_server(('127.0.0.1',0)) as holder:
        holder.settimeout(.5)
        assert check(holder)=='echo'
        fd=holder.fileno()
        subprocess.run([sys.executable,'-IuB',__file__,str(fd),action],pass_fds=(fd,),check=True,timeout=3)
        print(json.dumps(dict(kernel=os.uname().release,action=action,accepting=holder.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN),after=check(holder))))
