// SPDX-License-Identifier: MPL-2.0
/* fwprobe: tiny static network probe for the WCOS firewall guest check (Security, S4).
   Replaces busybox nc, which has no UDP support in this initramfs.
     fwprobe udpsend <ip> <port>            send one datagram; prints errno/strerror; exit 1 on error (e.g. EPERM)
     fwprobe udprecv <port> <secs>          listen <secs> seconds; writes ONLY received payload bytes to stdout,
                                           diagnostics to stderr; exit 0 if something arrived, 1 if nothing, 2 on error
     fwprobe tcpconnect <ip> <port> <secs>  non-blocking connect with timeout; prints result + elapsed ms;
                                           exit 0 connected, 1 error (errno printed), 3 timeout
   Build: gcc -static -O2 -o fwprobe fwprobe.c
*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static double now_ms(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000.0+t.tv_nsec/1e6;}

static int udpsend(const char *ip,int port){
  int s=socket(AF_INET,SOCK_DGRAM,0);struct sockaddr_in a;memset(&a,0,sizeof a);
  if(s<0){printf("udpsend: socket errno=%d (%s)\n",errno,strerror(errno));return 2;}
  a.sin_family=AF_INET;a.sin_port=htons(port);
  if(inet_pton(AF_INET,ip,&a.sin_addr)!=1){printf("udpsend: bad ip %s\n",ip);return 2;}
  ssize_t n=sendto(s,"wcos-fwprobe",13,0,(struct sockaddr*)&a,sizeof a);
  int e=errno;close(s);
  if(n<0){printf("udpsend %s:%d -> errno=%d (%s)\n",ip,port,e,strerror(e));return 1;}
  printf("udpsend %s:%d -> sent %zd bytes\n",ip,port,n);return 0;
}

static int udprecv(int port,int secs){
  int s=socket(AF_INET,SOCK_DGRAM,0);struct sockaddr_in a;memset(&a,0,sizeof a);
  if(s<0){fprintf(stderr,"udprecv: socket errno=%d (%s)\n",errno,strerror(errno));return 2;}
  a.sin_family=AF_INET;a.sin_port=htons(port);a.sin_addr.s_addr=htonl(INADDR_ANY);
  if(bind(s,(struct sockaddr*)&a,sizeof a)<0){fprintf(stderr,"udprecv: bind errno=%d (%s)\n",errno,strerror(errno));return 2;}
  double end=now_ms()+secs*1000.0;int got=0;char b[2048];
  for(;;){
    double left=end-now_ms();if(left<=0)break;
    struct pollfd p={s,POLLIN,0};int r=poll(&p,1,(int)left+1);
    if(r<0){if(errno==EINTR)continue;fprintf(stderr,"udprecv: poll errno=%d (%s)\n",errno,strerror(errno));return 2;}
    if(r==0)continue;
    ssize_t n=recv(s,b,sizeof b,0);
    if(n<0){fprintf(stderr,"udprecv: recv errno=%d (%s)\n",errno,strerror(errno));continue;}
    fwrite(b,1,n,stdout);got++;
  }
  fflush(stdout);
  fprintf(stderr,"udprecv port %d: %d datagram(s) in %d s\n",port,got,secs);
  close(s);return got?0:1;
}

static int tcpconnect(const char *ip,int port,double secs){
  int s=socket(AF_INET,SOCK_STREAM,0);struct sockaddr_in a;memset(&a,0,sizeof a);
  if(s<0){printf("tcpconnect: socket errno=%d (%s)\n",errno,strerror(errno));return 2;}
  a.sin_family=AF_INET;a.sin_port=htons(port);
  if(inet_pton(AF_INET,ip,&a.sin_addr)!=1){printf("tcpconnect: bad ip %s\n",ip);return 2;}
  fcntl(s,F_SETFL,O_NONBLOCK);
  double t0=now_ms();
  int r=connect(s,(struct sockaddr*)&a,sizeof a);int e=errno;
  if(r<0&&e==EINPROGRESS){
    struct pollfd p={s,POLLOUT,0};
    r=poll(&p,1,(int)(secs*1000));
    if(r==0){printf("tcpconnect %s:%d -> timeout after %.0f ms\n",ip,port,now_ms()-t0);close(s);return 3;}
    socklen_t l=sizeof e;getsockopt(s,SOL_SOCKET,SO_ERROR,&e,&l);r=e?-1:0;
  }
  double dt=now_ms()-t0;close(s);
  if(r<0){printf("tcpconnect %s:%d -> errno=%d (%s) after %.0f ms\n",ip,port,e,strerror(e),dt);return 1;}
  printf("tcpconnect %s:%d -> connected after %.0f ms\n",ip,port,dt);return 0;
}

int main(int c,char**v){
  if(c>=4&&!strcmp(v[1],"udpsend"))return udpsend(v[2],atoi(v[3]));
  if(c>=4&&!strcmp(v[1],"udprecv"))return udprecv(atoi(v[2]),atoi(v[3]));
  if(c>=5&&!strcmp(v[1],"tcpconnect"))return tcpconnect(v[2],atoi(v[3]),atof(v[4]));
  fprintf(stderr,"usage: fwprobe udpsend <ip> <port> | udprecv <port> <secs> | tcpconnect <ip> <port> <secs>\n");
  return 2;
}
