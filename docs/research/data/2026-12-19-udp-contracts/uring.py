"""No zl4. Exercise the kernel's UDP opcodes on otherwise identical local sockets in two private netns."""
import time, os, subprocess as sp, socket, platform, pathlib, select, struct
assert os.readlink('/proc/self/ns/net')!=os.readlink('/proc/1/ns/net')
print('kernel',platform.release(),platform.machine())
def ip(args):return sp.check_output(['ip',*args.split()],text=True).strip()
h=os.open('/proc/self/ns/net',os.O_RDONLY);os.unshare(os.CLONE_NEWNET);c=os.open('/proc/self/ns/net',os.O_RDONLY);os.setns(h)
ip('link add host type veth peer name client');ip(f'link set client netns /proc/{os.getpid()}/fd/{c}');ip('link set host up');ip('addr add 10.60.0.1/24 dev host')
os.setns(c);ip('link set client up');ip('addr add 10.60.0.2/24 dev client');os.setns(h)
for nb,mode in [(1,0),(1,1),(1,2),(0,2)]:
    os.setns(c);s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('10.60.0.2',0));os.setns(h)
    sp.check_call('tc qdisc add dev host root tbf rate 1024kbit burst 1540 latency 45s'.split())
    p=sp.Popen(['./uring',str(s.getsockname()[1]),str(nb),str(mode)],stdout=sp.PIPE,text=True)
    seen=set();last=time.monotonic();finish=last+8
    while time.monotonic()<finish:
        if not select.select([s],[],[],.04)[0]:
            if p.poll() is not None and time.monotonic()-last>.3:break
            continue
        pkt,addr=s.recvfrom(65535);i=struct.unpack('!I',pkt[:4])[0]; assert i not in seen and i<324 and pkt[4:]==bytes([i%251])*1196 and addr[0]=='10.60.0.1';seen.add(i);last=time.monotonic()
    print(p.communicate(timeout=1)[0].strip(), 'verified',len(seen),'rc',p.returncode);assert p.returncode==0
    s.close();sp.check_call('tc qdisc del dev host root'.split())
