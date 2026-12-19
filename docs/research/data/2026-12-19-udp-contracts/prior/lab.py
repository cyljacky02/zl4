"""Linux only: call through sudo unshare -n; no named namespaces, no production interfaces."""
import pathlib as P, os, sys, subprocess as sp, socket, time, re, select, signal, struct, hashlib, platform, collections, errno
assert os.readlink('/proc/1/ns/net')!=os.readlink('/proc/self/ns/net')
def cmd(*args): return sp.check_output(args,text=True).strip()
def ip(args): return cmd('ip',*args.split())
def here(): return os.open('/proc/self/ns/net', os.O_RDONLY)
H=here()
def new():
    os.unshare(os.CLONE_NEWNET); n=here();ip('link set lo up');os.setns(H);return n
C=new()
ip('link set lo up')
print('kernel',platform.release(),'arch',platform.machine(),'test',sys.argv[1], 'binary',cmd(sys.argv[2],'--version').split(' -D')[0])
def link(ns,name,side,peer):
    ip('link add '+name+' type veth peer name p'+name)
    ip('link set p'+name+f' netns /proc/{os.getpid()}/fd/{ns}')
    ip('link set '+name+' up');ip('addr add '+side+' dev '+name)
    os.setns(ns);ip('link set p'+name+' up');ip('addr add '+peer+' dev p'+name);os.setns(H)
def udp(family=socket.AF_INET): return socket.socket(family,socket.SOCK_DGRAM)
def get_metrics():
    with socket.create_connection(('127.0.0.1',28727),timeout=1.0) as s:
        s.sendall(b'GET /metrics HTTP/1.0\r\n\r\n');out=s.makefile('rb').read()
    fields=dict(re.findall(rb'^zl4_(\w+) (\d+)$',out,re.M))
    return {k:int(fields[k.encode()]) for k in ['udp_sessions_active','udp_sessions_opened','udp_packets_up','udp_packets_down','io_errors','udp_dropped','timeouts','sqes','sq_full','cq_overflow']}
def start(backends,filename,opts=''):
    cfg='workers 1\naffinity off\nmax_conns 128\nbuffers 512\nbuffer_size 4096\nsq_entries 128\nstats 127.0.0.1:28727\ntick 20ms\n'
    for addr,port,extra,be in backends:
        cfg+=f'listen udp {addr}:{port} {{\n {extra}\n {opts}\n server 127.0.0.1:{be.getsockname()[1]}\n}}\n'
    P.Path(filename+'.conf').write_text(cfg)
    with open(filename+'.log','w') as log:
        p=sp.Popen([sys.argv[2],'-c',filename+'.conf'],stdout=log,stderr=sp.STDOUT)
    until=time.monotonic()+3
    while time.monotonic()<until and p.poll() is None:
        try: get_metrics();return p
        except ConnectionRefusedError: time.sleep(.01)
    if p.poll() is None: p.kill();p.wait()
    raise RuntimeError(P.Path(filename+'.log').read_text()[:1400])
def end(p):
    if p.poll() is None: p.terminate()
    try: p.wait(timeout=3)
    except sp.TimeoutExpired: p.kill();p.wait()
    print('exit',p.returncode);assert p.returncode==0

def backend():
    b=udp();b.bind(('127.0.0.1',0));b.settimeout(2);return b

def policy():
    link(C,'s','10.60.0.1/24','10.60.0.2/24')
    os.setns(C);c=udp();c.bind(('10.60.0.2',0));ip('route add 192.0.2.0/24 via 10.60.0.1');os.setns(H)
    vip='192.0.2.123';ip('rule add to '+vip+'/32 priority 110 table 100');ip('route add local '+vip+'/32 dev lo table 100')
    # Every sender below is a new socket. The unprivileged process has zero effective capabilities.
    for table,nonlocal_bind in [('100',0),('100',1),('local+100',0)]:
        if table=='local+100': ip('route add local '+vip+'/32 dev lo table local')
        cmd('sysctl','-qw',f'net.ipv4.ip_nonlocal_bind={nonlocal_bind}')
        for priv in (False,True):
            child=os.fork()
            if child:
                assert os.waitpid(child,0)[1]==0; continue
            if not priv:
                os.setgroups([]);os.setgid(int(os.environ['SUDO_GID']));os.setuid(int(os.environ['SUDO_UID']))
                assert int(re.search('CapEff:\\s+(\\w+)',P.Path('/proc/self/status').read_text()).group(1),16)==0
            for flag in ('ordinary','freebind','transparent'):
                with udp() as s:
                    setting='ok'
                    if flag!='ordinary':
                        try: s.setsockopt(socket.IPPROTO_IP,15 if flag=='freebind' else 19,1)
                        except OSError as e: setting=errno.errorcode[e.errno]
                    ctrl=struct.pack('=I4s4x',0,socket.inet_aton(vip))
                    data=f'{table},{nonlocal_bind},{priv},{flag}'.encode()
                    try:
                        s.sendmsg([data],[(socket.IPPROTO_IP,8,ctrl)],0,c.getsockname());c.settimeout(1)
                        r,src=c.recvfrom(1024);assert r==data and src[0]==vip;result='received-correct'
                    except OSError as e: result=errno.errorcode.get(e.errno,'timeout')
                    print(f'table={table} nonlocal_bind={nonlocal_bind} privileged={priv} {flag} setup={setting} send={result}')
            os._exit(0)
    b=backend();p=start([('0.0.0.0',27801,'',b),('[::]',27802,'',b),('[::ffff:0.0.0.0]',27803,'',b)],'live-policy')
    try:
        for state in ('local','custom-only','local-restored'):
            if state=='custom-only':ip('route del local '+vip+'/32 dev lo table local')
            if state=='local-restored':ip('route add local '+vip+'/32 dev lo table local')
            before=get_metrics();peers=[];ok=[]
            for port in (27801,27802,27803):
                msg=f'{state}/{port}'.encode();c.sendto(msg,(vip,port));r,peer=b.recvfrom(256);assert r==msg
                peers.append(peer[1]);b.sendto(b'R'+msg,peer)
                if select.select([c],[],[],.3)[0]:
                    r,source=c.recvfrom(256);assert r==b'R'+msg;ok.append(source)
                else:ok.append(None)
            after=get_metrics();print('unchanged flow',state,'backend_ports',peers,'reply_sources',ok,'delta',{k:after[k]-v for k,v in before.items() if k in ('udp_sessions_opened','udp_packets_up','udp_packets_down','io_errors')})
    finally: end(p)

def pressure():
    link(C,'s','10.60.0.1/24','10.60.0.2/24')
    ip('-6 addr add fd10::1/64 dev s nodad')
    vs=['192.0.2.'+str(i) for i in (1,2,3,4,5,6)]
    v6=['fd11::'+str(i) for i in (1,2,3,4,5,6)]
    for a in vs: ip('addr add '+a+'/32 dev lo')
    for a in v6: ip('-6 addr add '+a+'/128 dev lo nodad')
    os.setns(C);ip('-6 addr add fd10::2/64 dev ps nodad');ip('route add 192.0.2.0/24 via 10.60.0.1');ip('-6 route add fd11::/64 via fd10::1')
    c4=udp();c6=udp(socket.AF_INET6); c4.bind(('10.60.0.2',0));c6.bind(('fd10::2',0));os.setns(H)
    variant=sys.argv[3] if len(sys.argv)>3 else 'mixed'
    n=int(sys.argv[4]) if len(sys.argv)>4 else 54
    sndbuf=int(sys.argv[5]) if len(sys.argv)>5 else 1
    print('variant',variant,'N',n,'sndbuf',sndbuf)
    extra=[]
    if variant=='matched':
        os.setns(C);extra=[udp() for _ in range(6)];os.setns(H)
    b=backend();p=start([('0.0.0.0',27901,'',b),('[::]',27902,'',b)],'pressure',f'sndbuf {sndbuf}')
    try:
        ring=next(f for f in P.Path(f'/proc/{p.pid}/fd').iterdir() if os.readlink(f)=='anon_inode:[io_uring]')
        fdinfo=P.Path(f'/proc/{p.pid}/fdinfo/{ring.name}')
        missed_reads=0
        def sample():
            nonlocal missed_reads
            for _ in range(60):
                info=fdinfo.read_text()
                if 'SqMask:' in info: break
                # Linux 6.18 fdinfo takes a trylock and may omit ring details.
                missed_reads+=1;time.sleep(.0002)
            else: raise RuntimeError('no ring observation')
            n=len(re.findall(r'^\s*op=(?:9|26),',info,re.M))
            return [int(re.search(k+r':\s*(\w+)',info).group(1),0) for k in ('SqMask','SqHead','SqTail')]+[n]
        # The UDP client is unconnected, so even packets from a different address/port are visible.
        for case in (('v4','dual-mixed') if variant=='mixed' else ('v4',)):
            port=27901 if case=='v4' else 27902
            clients=[(c4,a) for a in vs] if case=='v4' else [(c4,vs[i//2]) if i%2==0 else (c6,v6[i//2]) for i in range(6)]
            if variant=='matched':clients=[(c,'10.60.0.1') for c in extra]
            if variant=='original-count':clients=clients[:3]
            peers=[]; expected={}; num=n
            for idx,(c,addr) in enumerate(clients):
                r=f'{case}/{idx}'.encode();c.sendto(r,(addr,port));data,peer=b.recvfrom(256);assert data==r;peers.append(peer)
                for j in range(num):
                    frame=hashlib.shake_256(r+b'/'+str(j).encode()).digest(1200)
                    expected[frame]=(idx,j,c,addr)
            assert len(set(peers))==len(clients)
            print('begin',case,'client_ports',[c.getsockname()[1] for c,addr in clients],'upstream_ports',[a[1] for a in peers])
            cmd('tc','qdisc','add','dev','s','root','tbf','rate','1024kbit','burst','1540','latency','45s')
            before=get_metrics();ini=sample();assert ini[0]==127
            tick=time.monotonic();last=tick
            for data,(idx,j,c,addr) in expected.items(): b.sendto(data,peers[idx]);
            samples=[];seen=set();counts=collections.Counter();order={i:[] for i in range(len(peers))};first=None
            sockets=list({c for c,_ in clients})
            while time.monotonic()-tick<7 and time.monotonic()-last<.8:
                if len(samples)<24: samples.append(sample())
                r,_,_=select.select(sockets,[],[],.1 if len(seen)==len(expected) else .04)
                if not r and len(seen)==len(expected):break
                for c in r:
                    frame,src=c.recvfrom(65535);last=time.monotonic()
                    if frame not in expected:counts['unexpected_bytes']+=1;continue
                    idx,j,intended,addr=expected[frame]
                    if frame in seen:counts['duplicates']+=1;continue
                    seen.add(frame)
                    if c is not intended or src[:2]!=(addr,port):counts['wrong_tuple']+=1;continue
                    order[idx].append(j);counts['exact']+=1
            counts['missing']=len(expected)-len(seen)
            print('end',case,'elapsed',round(time.monotonic()-tick,2),'expected',len(expected),'counts',dict(counts),'out_of_order_flows',sum(xs!=sorted(xs) for xs in order.values()),'/',len(order))
            print('ring [SQmask,head,tail,pending_SENDMSG_or_SEND] start',ini,'peak',max(samples,key=lambda row:row[3]),'final',sample(),'samples',len(samples),'unavailable reads',missed_reads)
            print('egress',cmd('tc','-s','qd','show','dev','s').splitlines()[:3])
            print('metrics delta',{k:v-before[k] for k,v in get_metrics().items()})
            cmd('tc','qdisc','del','dev','s','root')
            if len(sys.argv)>6 and sys.argv[6]=='require-all': assert counts['exact']==len(expected) and sum(counts.values())==len(expected),counts
    finally: end(p)

if sys.argv[1]=='policy':policy()
elif sys.argv[1]=='pressure':pressure()
else:raise ValueError('mode')
