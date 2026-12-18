import collections, errno, hashlib, ipaddress, os, select, socket, struct, subprocess, sys, threading, time
from pathlib import Path

ROOT = Path('/work'); PORTS = {'v4': 29040, 'v6': 29060, 'b4': 29041, 'b6': 29061, 'm4': 29042, 'slow': 29043}

def run(*args, inp=None):
    return subprocess.run(args, input=inp, check=True, text=True, stdout=subprocess.PIPE).stdout

def ip(*args): return run('ip',*args)
def h(*args): return ip('-n','host',*args)

def setup():
    for ns in ('host','client','other'):
        ip('netns','add',ns); ip('-n',ns,'link','set','lo','up')
    for n, ns, hif, cif in [(1,'client','hp','cp'),(2,'other','hq','cq')]:
        ip('link','add',hif,'type','veth','peer','name',cif)
        ip('link','set',hif,'netns','host'); ip('link','set',cif,'netns',ns)
        h('link','set',hif,'up'); ip('-n',ns,'link','set',cif,'up')
        h('addr','add',f'192.0.{n}.1/24','dev',hif)
        h('addr','add',f'fd9f:{n}::1/64','dev',hif,'nodad')
        h('addr','add','fe80::149/64','dev',hif,'nodad')
        ip('-n',ns,'addr','add',f'192.0.{n}.99/24','dev',cif)
        ip('-n',ns,'addr','add',f'fd9f:{n}::99/64','dev',cif,'nodad')
        ip('-n',ns,'addr','add','fe80::99/64','dev',cif,'nodad')
    h('addr','add','192.0.1.12/24','dev','hp'); h('addr','add','fd9f:1::12/64','dev','hp','nodad')
    h('route','add','local','198.19.0.0/24','dev','lo'); h('-6','route','add','local','fd9f:149::/64','dev','lo')
    for table, nets, via in [([],['192.0.2.0/24','198.19.0.0/24'],'192.0.1.1'),(['-6'],['fd9f:2::/64','fd9f:149::/64'],'fd9f:1::1')]:
        for net in nets: ip('-n','client',*table,'route','add',net,'via',via)
    # Receiver (host) gets both a locally joined v4 group and v6 group.
    ip('-n','client','route','add','224.0.0.0/4','dev','cp'); ip('-n','other','route','add','224.0.0.0/4','dev','cq')
    ip('-n','client','route','add','default','via','192.0.1.1'); ip('-n','client','-6','route','add','ff00::/8','dev','cp')
    h('neigh','replace','192.0.1.99','lladdr', mac('client','cp'),'nud','permanent','dev','hp')

def mac(ns,dev):
    s=ip('-n',ns,'-o','link','show',dev); return s.split('link/ether ')[1].split()[0]

def cli_cmd(ns,*args): return run('ip','netns','exec',ns,'python3','-u',str(ROOT/'matrix.py'),*args)

def backend():
    b=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); b.bind(('127.0.0.1',29999)); b.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,2**20)
    m4=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); m4.setsockopt(socket.IPPROTO_IP,socket.IP_ADD_MEMBERSHIP,socket.inet_aton('239.192.149.4')+socket.inet_aton('192.0.1.1'))
    m6=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); m6.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_JOIN_GROUP,socket.inet_pton(socket.AF_INET6,'ff02::149')+struct.pack('@I',socket.if_nametoindex('hp')))
    while True:
        d,peer=b.recvfrom(65535)
        print('up',len(d),d[:26].hex(),peer[1],flush=True)
        if d.startswith(b'BURST|'):
            for j in range(12):
                t=d+b'|'+j.to_bytes(2,'big'); b.sendto(t+hashlib.shake_256(t).digest(900-len(t)),peer)
        elif d.startswith(b'BOUNDARY|'):
            n=int(d.split(b'|',2)[1]); b.sendto(hashlib.shake_256(d).digest(n),peer)
        else: b.sendto(d,peer)

def sock(dst,bind=None,dev='cp'):
    fam=socket.AF_INET6 if ':' in dst else socket.AF_INET
    s=socket.socket(fam,socket.SOCK_DGRAM); s.settimeout(.30)
    if fam==socket.AF_INET:
        s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)
        s.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton('192.0.1.99'))
    if bind is not None:
        if bind == 'linklocal': s.bind(('fe80::99',39499,0,socket.if_nametoindex(dev)))
        else: s.bind((bind,0))
    return s

def to(dst,port,dev='cp'):
    if dst.startswith(('fe80:','ff02:')): return (dst,port,0,socket.if_nametoindex(dev))
    return (dst,port)

def exchange(label,dst,l,body,connect=False,expected=None):
    s=sock(dst); where=to(dst,PORTS[l]);
    try:
        if connect: s.connect(where); s.send(body)
        else: s.sendto(body,where)
        actual,peer=s.recvfrom(65535)
        print(label,'len='+str(len(actual)),'same='+str(actual==(body if expected is None else expected)),'src='+peer[0]+':'+str(peer[1]))
    except OSError as e: print(label,type(e).__name__,e.errno)
    s.close()

def matrix():
    for l, ds in [('v4',['192.0.1.1','192.0.1.12','192.0.2.1','198.19.0.32']),('v6',['192.0.1.12','192.0.2.1','198.19.0.32','fd9f:1::1','fd9f:1::12','fd9f:2::1','fd9f:149::32','fe80::149']),('m4',['192.0.1.12','198.19.0.32']),('b4',['192.0.1.12']),('b6',['fd9f:1::12'])]:
        for dst in ds:
            for connected in [False,True]:
                label=f'{l}/{dst}/{"connected" if connected else "open"}'; exchange(label,dst,l,label.encode(),connected)
    for l,dst in [('v4','192.0.1.255'),('v4','255.255.255.255'),('v4','239.192.149.4'),('v6','192.0.1.255'),('v6','239.192.149.4'),('v6','ff02::149')]:
        label=f'group/{l}/{dst}'; exchange(label,dst,l,label.encode())
    for l,dst,cap in [('v4','192.0.1.1',4025),('v6','192.0.1.1',3985),('v6','fd9f:1::1',3985),('b4','192.0.1.12',4053),('b6','fd9f:1::12',4053)]:
        for n in sorted({0,cap,cap+1,4053}):
            label=f'limit/{l}/{dst}/{n}'; exchange(label,dst,l,(label.encode()+b'.'*n)[:n],True)
        for n in [4097,4098]:
            body=f'BOUNDARY|{n}|{l}/{dst}'.encode(); exchange(f'reply-limit/{l}/{dst}/{n}',dst,l,body,True,hashlib.shake_256(body).digest(n))

def scopes(dev):
    s=sock('fe80::149','linklocal',dev)
    pkt=('scope|'+dev).encode(); s.connect(to('fe80::149',PORTS['v6'],dev)); s.send(pkt)
    try:
        got,peer=s.recvfrom(65535); print('scope',dev,'same',got==pkt,'src',peer)
    except (socket.timeout,ConnectionRefusedError) as e: print('scope',dev,type(e).__name__)

def pair():
    for l,ds,addr in [('v4',['192.0.1.1','192.0.1.12','192.0.2.1','198.19.0.32'],'192.0.1.99'),('v6',['fd9f:1::1','fd9f:1::12','fd9f:2::1','fd9f:149::32'],'fd9f:1::99'),('v6',['192.0.1.1','192.0.1.12'], '192.0.1.99')]:
        s=sock(ds[0],addr); expected={}
        for rnd in range(4):
            for d in ds:
                pkt=f'pair/{l}/{d}/{rnd}'.encode(); expected[pkt]=(d,PORTS[l]); s.sendto(pkt,to(d,PORTS[l]))
        bad=[]; saved=set()
        try:
            while True:
                p,src=s.recvfrom(65535)
                if p in saved or expected.get(p)!=src[:2]: bad.append((p,src))
                saved.add(p)
        except socket.timeout: pass
        print('pair',l,'total',len(expected),'got',len(saved),'wrong',bad); s.close()

def pressure():
    socks={}; port=PORTS['slow']
    for i in range(4):
        dst=['192.0.1.1','192.0.1.12'][i%2]; s=sock(dst,'192.0.1.99'); s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,2**20); s.setblocking(False); socks[s]=(i,dst)
    for epoch in range(34):
        expected={}; seen=set(); wrong=[]
        for s,(i,dst) in socks.items():
            pkt=f'BURST|{epoch:03d}|{i}'.encode(); s.sendto(pkt,(dst,port))
            for j in range(12):
                t=pkt+b'|'+j.to_bytes(2,'big'); expected[t+hashlib.shake_256(t).digest(900-len(t))]=(i,dst,port)
        until=time.monotonic()+1.5
        while time.monotonic()<until and len(seen)<len(expected):
            rr,_,_=select.select(list(socks),[],[],.15)
            for s in rr:
                d,src=s.recvfrom(65535); want=(socks[s][0],*src[:2]);
                if expected.get(d)!=want or d in seen: wrong.append((d[:16].hex(),src,want))
                seen.add(d)
        print('pressure',epoch,'expected',len(expected),'got',len(seen),'wrong',wrong)

def start(version,workers):
    cp=ROOT/'run.conf'; cp.write_text(f'workers {workers}\naffinity off\nbuffers 256\nbuffer_size 4097\nsq_entries 64\nmax_conns 1024\n'+''.join(f'listen udp {addr}:{PORTS[l]} {{\n  server 127.0.0.1:29999\n'+('  sndbuf 1\n' if l=='slow' else '')+'}\n' for l,addr in [('v4','0.0.0.0'),('v6','[::]'),('m4','[::ffff:0.0.0.0]'),('b4','192.0.1.12'),('b6','[fd9f:1::12]'),('slow','0.0.0.0')]))
    log=open(ROOT/f'{version}.log','w'); p=subprocess.Popen(['ip','netns','exec','host',str(ROOT/'bin'/version),'-c',str(cp)],stdout=log,stderr=log)
    time.sleep(.25)
    if p.poll() is not None: raise RuntimeError(Path(log.name).read_text())
    return p

def drive():
    print('kernel',os.uname().release); setup()
    for version in ('base','patched'):
        blog=open(ROOT/f'{version}.up.log','w')
        b=subprocess.Popen(['ip','netns','exec','host','python3','-u',str(ROOT/'matrix.py'),'backend'],stdout=blog,stderr=blog)
        p=start(version,1)
        try:
            print(version,'matrix'); print(cli_cmd('client','matrix'),end=''); print(version,'same socket'); print(cli_cmd('client','pair'),end='')
            for ns,dev in [('client','cp'),('other','cq')]: print(version,cli_cmd(ns,'scopes',dev),end='')
            if version=='patched':
                # Qdisc keeps send-buffer charges live across several io_uring submissions.
                run('ip','netns','exec','host','tc','qdisc','add','dev','hp','root','tbf','rate','3mbit','burst','1800','latency','5s')
                print(run('ip','netns','exec','host','ss','-6','-u','-a','-m'))
                print(run('ip','netns','exec','host','ss','-4','-u','-a','-m'))
                print(cli_cmd('client','pressure'),end='')
                print(run('ip','netns','exec','host','tc','-s','qdisc','show','dev','hp'))
        finally:
            p.terminate(); p.wait(timeout=5); b.terminate(); b.wait(timeout=5)
        sys.stdout.flush()
        for tag, count in collections.Counter(x.split()[2] for x in Path(blog.name).read_text().splitlines() if x.startswith('up')).items():
            if tag.startswith('706169722f') and count != 1: print('unexpected upstream copies',tag,count)
        by_flow=collections.defaultdict(set)
        for x in Path(blog.name).read_text().splitlines():
            if not x.startswith('up'): continue
            _,n,hx,src=x.rstrip().split(' ')
            d=bytes.fromhex(hx).decode('ascii','ignore');
            if d.startswith('pair/'): by_flow['/'.join(d.split('/')[:3])].add(int(src))
        print(version,'backend sessions',dict(by_flow))

if __name__=='__main__': globals()[sys.argv[1]](*sys.argv[2:])
