/* Optional POSIX smoke driver for synthetic fixtures only. */
#define _XOPEN_SOURCE 700
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <termios.h>
#include <string.h>
#include <stdio.h>
#include <signal.h>
#include <poll.h>
#include <errno.h>
#ifdef __APPLE__
#include <util.h>
#else
#include <pty.h>
#endif
#include "fixture.h"

int main(int argc,char **argv) {
    int master,status,sent=0,i;
    pid_t pid;
    if (argc<4) return 3;
    pid=forkpty(&master,NULL,NULL,NULL);
    if (pid<0) return 3;
    if (!pid) { execv(argv[1],argv+1); _exit(4); }
    for (i=0;i<600;i++) {
        struct pollfd p={master,POLLIN,0};
        struct termios t;
        char scratch[1024];
        if (waitpid(pid,&status,WNOHANG)==pid) {
            close(master);
            return WIFEXITED(status)?WEXITSTATUS(status):5;
        }
        if (poll(&p,1,50)>0 && (p.revents&POLLHUP)) {
            if (waitpid(pid,&status,0)!=pid) return 5;
            close(master);
            return WIFEXITED(status)?WEXITSTATUS(status):5;
        }
        if (p.revents&POLLIN) {
            ssize_t n=read(master,scratch,sizeof(scratch));
            if (n<0 && errno!=EIO) break;
            memset(scratch,0,sizeof(scratch));
            if (!sent && !tcgetattr(master,&t) && !(t.c_lflag&ECHO)) {
                const char *sample=SAMPLE_TEXT "\r123456789j18j18k3q";
                if (write(master,sample,strlen(sample))!=(ssize_t)strlen(sample)) break;
                sent=1;
            }
        }
    }
    kill(pid,SIGKILL); waitpid(pid,&status,0); close(master);
    return 6;
}
