#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include "w7_2a_ahb_sync.h"
int main(void) {
    int s[2], p[2];
    char b = 0;
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, s) && !pipe(p));
    for (int i = 0; i < 128; ++i) {
        assert(!w72_sync_file(s[0], p[0]));
        int fd = w72_sync_file(s[1], -1);
        assert(fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC));
        assert(write(p[1], "1", 1) == 1 && read(fd, &b, 1) == 1 && b == '1');
        close(fd);
        assert(write(s[0], "F", 1) == 1 && w72_sync_file(s[1], -1) == -1);
    }
    close(s[0]);
    assert(w72_sync_file(s[1], -1) == -1);
    close(s[1]);
    close(p[0]);
    close(p[1]);
}
