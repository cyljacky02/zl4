import hashlib, os, select, socket, subprocess, sys, time
import matrix

P=matrix.PORTS['slow']; N=12

def slow():
    socks={}; expect={}; seen=set(); bad=[]
    for i in range(4):
        d=('192.0.1.1','192.0.1.12')[i%2]; s=matrix.sock(d,'192.0.1.99'); s.setblocking(False); socks[s]=(i,d)
        p=f'BURST|wrap|{i}'.encode(); s.sendto(p,(d,P))
        for j in range(N):
            t=p+b'|'+j.to_bytes(2,'big'); expect[t+hashlib.shake_256(t).digest(900-len(t))]=(i,d,P)
    first=None; now=time.monotonic()
    print('started',round(now,6),flush=True)
    while len(seen)<len(expect) and time.monotonic()-now<7:
        rr,_,_=select.select(list(socks),[],[],.1)
        for s in rr:
            x,src=s.recvfrom(65535)
            if first is None: first=time.monotonic()
            k=(socks[s][0],*src[:2])
            if x in seen or expect.get(x)!=k: bad.append((x[:15].hex(),k))
            seen.add(x)
    print('slow first',round(first or 0,6),'last',round(time.monotonic(),6),'unique',len(seen),'of',len(expect),'bad',bad)

def fast():
    d='192.0.2.1'; s=matrix.sock(d,'192.0.2.99',dev='cq'); s.connect((d,matrix.PORTS['v4'])); ok=0; now=time.monotonic()
    for i in range(300):
        p=f'fast|{i:03d}'.encode(); s.send(p); ok+=(s.recv(4096)==p)
    print('fast start',round(now,6),'done',round(time.monotonic(),6),'correct',ok,'of',300)

def drive():
    print('kernel',os.uname().release); matrix.setup()
    blog=open('/work/overlap.up.log','w'); b=subprocess.Popen(['ip','netns','exec','host','python3','-u','/work/matrix.py','backend'],stdout=blog,stderr=blog)
    p=matrix.start('patched',1)
    try:
        matrix.run('ip','netns','exec','host','tc','qdisc','add','dev','hp','root','tbf','rate','128kbit','burst','1800','latency','5s')
        with subprocess.Popen(['ip','netns','exec','client','python3','-u',__file__,'slow'],stdout=subprocess.PIPE,text=True) as slow:
            print(slow.stdout.readline().strip(),flush=True)
            time.sleep(.12)
            ss=matrix.run('ip','netns','exec','host','ss','-4','-u','-a','-m','sport','=',':'+str(P)); print(ss)
            print(matrix.run('ip','netns','exec','other','python3','-u',__file__,'fast'),end='')
            print(slow.communicate(timeout=8)[0],end='')
        print(matrix.run('ip','netns','exec','host','tc','-s','qdisc','show','dev','hp'))
    finally:
        p.terminate(); p.wait(timeout=5); b.terminate(); b.wait(timeout=5)
        for x in open('/work/patched.log'):
            if x.startswith('[info ] zl4_') and any(k in x for k in ('udp_','io_errors','sq_full','sqes ')): print(x,end='')

if __name__=='__main__': globals()[sys.argv[1]](*sys.argv[2:])
