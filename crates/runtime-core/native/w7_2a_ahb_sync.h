/* One sync_file after a successful imported frame. Stream payload and fd
 * travel together. Unusable ancillary data must never leak a descriptor. */
#ifndef W72_AHB_SYNC_H
#define W72_AHB_SYNC_H
#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>
#include <string.h>
#define W72_FRAME_AHB 2u
#define W72_ACK_RELEASE 2u
#define W72_ACK_FALLBACK 4u
static inline int w72_sync_file(int sock, int fd) {
    union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } buf = {0};
    char byte = 'F';
    struct iovec v = { &byte, 1 };
    struct msghdr m = { .msg_iov=&v, .msg_iovlen=1, .msg_control=buf.data, .msg_controllen=sizeof(buf.data) };
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    ssize_t n;
    if (fd >= 0) {
        c->cmsg_level=SOL_SOCKET; c->cmsg_type=SCM_RIGHTS; c->cmsg_len=CMSG_LEN(sizeof(fd));
        memcpy(CMSG_DATA(c), &fd, sizeof(fd));
        do { n=sendmsg(sock, &m, MSG_NOSIGNAL); } while (n<0 && errno==EINTR);
        return n==1 ? 0 : -1;
    }
    do { n=recvmsg(sock, &m, MSG_CMSG_CLOEXEC); } while (n<0 && errno==EINTR);
    if (n!=1) return -1;
    size_t clen = m.msg_controllen <= sizeof(buf.data) ? m.msg_controllen : sizeof(buf.data);
    const unsigned char *ctrl_base = (const unsigned char *)buf.data;
    const unsigned char *ctrl_end = ctrl_base + clen;
    for (c=CMSG_FIRSTHDR(&m); c; c=CMSG_NXTHDR(&m,c)) {
        const unsigned char *c_ptr = (const unsigned char *)c;
        const unsigned char *data = (const unsigned char *)CMSG_DATA(c);
        if (c->cmsg_len < CMSG_LEN(0) || c_ptr < ctrl_base || data < ctrl_base || data > ctrl_end) break;
        size_t rem_cmsg = (size_t)(ctrl_end - c_ptr);
        if (c->cmsg_len > rem_cmsg) break;
        if (c->cmsg_level!=SOL_SOCKET || c->cmsg_type!=SCM_RIGHTS) continue;
        size_t payload_len = c->cmsg_len - CMSG_LEN(0);
        size_t avail = (size_t)(ctrl_end - data);
        if (payload_len > avail) payload_len = avail;
        size_t count = payload_len / sizeof(int);
        for (size_t i=0;i<count;i++) {
            int got; memcpy(&got, data+i*sizeof(got), sizeof(got));
            if (count==1 && fd<0 && byte=='F' && !(m.msg_flags&MSG_CTRUNC)) fd=got;
            else close(got);
        }
    }
    return fd;
}
#endif
