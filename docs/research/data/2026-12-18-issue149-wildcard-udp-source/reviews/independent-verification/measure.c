#define _GNU_SOURCE
#include <sys/socket.h>
#include <arpa/inet.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <assert.h>
#define N 65536
#define WINDOW 16
#define NF 4
struct packet { unsigned int id,flow; char payload[1192]; };
static uint64_t ticks(clockid_t clk) {struct timespec ts; assert(clock_gettime(clk,&ts)==0);return ts.tv_sec*1000000000ULL+ts.tv_nsec;}
static int udp(void){int s=socket(AF_INET,SOCK_DGRAM,0); assert(s!=-1);return s;}
static void tx(int s, unsigned f,unsigned id) {struct packet p={.id=id,.flow=f}; assert(send(s,&p,64,0)==64);}
int main(int argc,char **argv){
 assert(argc==2 || argc==3); struct sockaddr_in dst={.sin_family=AF_INET,.sin_port=htons(atoi(argv[1])),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
 if(argc==2){
   int b=udp();assert(!bind(b,(void*)&dst,sizeof(dst)));puts("READY");fflush(stdout);
   for(;;){struct sockaddr_in src={0};socklen_t sl=sizeof(src);struct packet p={0};assert(recvfrom(b,&p,sizeof(p),0,(void*)&src,&sl)==64);assert(sendto(b,&p,sizeof(p),0,(void*)&src,sl)==sizeof(p));}
 }
 struct pollfd s[NF]={0};unsigned sent[NF]={0};static unsigned char got[NF][N/NF];
 clockid_t cpu;assert(!clock_getcpuclockid(atoi(argv[2]),&cpu));
 for(int i=0;i<NF;i++){s[i].fd=udp();s[i].events=POLLIN;assert(!connect(s[i].fd,(void*)&dst,sizeof(dst)));}
 uint64_t wall0=ticks(CLOCK_MONOTONIC),cpu0=ticks(cpu);int count=0;
 for(int i=0;i<NF;i++)for(int j=0;j<WINDOW;j++)tx(s[i].fd,i,sent[i]++);
 while(count<N){assert(poll(s,NF,1200)>0);for(unsigned i=0;i<NF;i++)if(s[i].revents&POLLIN){
    struct packet p;ssize_t rc=recv(s[i].fd,&p,sizeof(p),MSG_TRUNC);assert(rc==1200&&p.flow==i&&p.id<N/NF&&!got[i][p.id]);got[i][p.id]=1;count++;
    if(sent[i]<N/NF)tx(s[i].fd,i,sent[i]++);
 }}
 uint64_t elapsed=ticks(cpu)-cpu0, wall=ticks(CLOCK_MONOTONIC)-wall0;
 printf("%d %llu %llu\n", count,(unsigned long long)elapsed,(unsigned long long)wall);
}
