// Non-zl4 UDP comparison. Every descriptor, header, iovec, control and payload remains live, unique and unchanged until all CQEs have arrived.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <liburing.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#define COUNT 324
struct frame { unsigned char data[1200]; struct iovec io; struct msghdr msg; union { struct cmsghdr align; unsigned char raw[CMSG_SPACE(sizeof(struct in_pktinfo))]; } c; };
static struct frame frames[COUNT];
int main(int argc,char **argv){
 assert(argc==4); int port=atoi(argv[1]), nb=atoi(argv[2]),mode=atoi(argv[3]);
 int fd=socket(AF_INET,SOCK_DGRAM|(nb?SOCK_NONBLOCK:0),0);assert(fd>=0);
 int n=1; socklen_t l=sizeof(n);assert(!setsockopt(fd,SOL_SOCKET,SO_SNDBUF,&n,l));assert(!getsockopt(fd,SOL_SOCKET,SO_SNDBUF,&n,&l));
 struct sockaddr_in bindto={.sin_family=AF_INET},dest={.sin_family=AF_INET,.sin_port=htons(port)};
 assert(inet_pton(AF_INET,"10.60.0.2",&dest.sin_addr)==1);assert(!bind(fd,(struct sockaddr*)&bindto,sizeof(bindto)));
 struct io_uring r;assert(io_uring_queue_init(512,&r,IORING_SETUP_SINGLE_ISSUER|IORING_SETUP_DEFER_TASKRUN)==0);
 for(unsigned i=0;i<COUNT;i++){
  struct frame *f=&frames[i]; uint32_t id=htonl(i);memset(f->data,i%251,sizeof f->data);memcpy(f->data,&id,sizeof id);
  f->io=(struct iovec){.iov_base=f->data,.iov_len=sizeof f->data};
  f->msg=(struct msghdr){.msg_name=&dest,.msg_namelen=sizeof(dest),.msg_iov=&f->io,.msg_iovlen=1};
  if(mode==2){
   f->msg.msg_control=f->c.raw; f->msg.msg_controllen=CMSG_LEN(sizeof(struct in_pktinfo));
   struct cmsghdr *h=CMSG_FIRSTHDR(&f->msg);h->cmsg_level=IPPROTO_IP;h->cmsg_type=IP_PKTINFO;h->cmsg_len=f->msg.msg_controllen;
   struct in_pktinfo *pkt=(void*)CMSG_DATA(h); assert(inet_pton(AF_INET,"10.60.0.1",&pkt->ipi_spec_dst)==1);
  }
  struct io_uring_sqe *q=io_uring_get_sqe(&r);assert(q);
  if(mode) io_uring_prep_sendmsg(q,fd,&f->msg,MSG_NOSIGNAL);
  else { io_uring_prep_send(q,fd,f->data,sizeof(f->data),MSG_NOSIGNAL);io_uring_prep_send_set_addr(q,(struct sockaddr*)&dest,sizeof(dest)); }
  io_uring_sqe_set_data64(q,i);
 }
 assert(io_uring_submit(&r)==COUNT);int ok=0,again=0,other=0; unsigned char done[COUNT]={0};
 for(int i=0;i<COUNT;i++){
  struct io_uring_cqe *e;assert(!io_uring_wait_cqe(&r,&e));assert(e->user_data<COUNT&&!done[e->user_data]++);
  if(e->res==1200)ok++;else if(e->res==-EAGAIN)again++;else{other++;fprintf(stderr,"other res=%d\n",e->res);}
  io_uring_cqe_seen(&r,e);
 }
 printf("SQ=512 N=%d sndbuf=%d O_NONBLOCK=%d opcode=%s CQE_ok=%d EAGAIN=%d other=%d\n",COUNT,n,nb,mode==2?"SENDMSG+pktinfo":mode?"SENDMSG":"SEND",ok,again,other);
 io_uring_queue_exit(&r);close(fd);return other!=0;
}
