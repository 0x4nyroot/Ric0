#ifndef RICO_TEST_HTTP_MOCK_H
#define RICO_TEST_HTTP_MOCK_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    pid_t pid;
    int stop_write_fd;
    uint16_t port;
} test_http_mock_t;

static inline uint16_t test_http_get_unused_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    uint16_t port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        socklen_t len = sizeof(addr);
        if (getsockname(fd, (struct sockaddr *)&addr, &len) == 0) {
            port = ntohs(addr.sin_port);
        }
    }
    close(fd);
    return port;
}

static inline int test_http_mock_start(test_http_mock_t *mock) {
    if (!mock) return -1;
    memset(mock, 0, sizeof(*mock));
    mock->stop_write_fd = -1;
    mock->pid = -1;

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) return -1;

    int opt = 1;
    (void)setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(listen_fd, 32) != 0) {
        close(listen_fd);
        return -1;
    }

    socklen_t len = sizeof(addr);
    if (getsockname(listen_fd, (struct sockaddr *)&addr, &len) != 0) {
        close(listen_fd);
        return -1;
    }
    uint16_t port = ntohs(addr.sin_port);

    int pipe_fds[2];
    if (pipe(pipe_fds) != 0) {
        close(listen_fd);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipe_fds[0]);
        close(pipe_fds[1]);
        close(listen_fd);
        return -1;
    }

    if (pid == 0) {
        close(pipe_fds[1]);
        (void)signal(SIGPIPE, SIG_IGN);

        struct pollfd fds[2];
        fds[0].fd = listen_fd;
        fds[0].events = POLLIN;
        fds[1].fd = pipe_fds[0];
        fds[1].events = POLLIN;

        static const char kMockHttpResp[] =
            "HTTP/1.1 200 OK\r\n"
            "Server: Rric00TestMock/1.0\r\n"
            "Content-Security-Policy: default-src 'self'\r\n"
            "X-Frame-Options: DENY\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
            "Set-Cookie: rric_session=canary; HttpOnly; Secure; SameSite=Strict\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 2\r\n"
            "Connection: close\r\n"
            "\r\n"
            "OK";

        static const char kMockRateLimitResp[] =
            "HTTP/1.1 429 Too Many Requests\r\n"
            "Retry-After: 60\r\n"
            "Content-Length: 12\r\n"
            "Connection: close\r\n"
            "\r\n"
            "Rate Limited";

        for (;;) {
            fds[0].revents = 0;
            fds[1].revents = 0;
            int prc = poll(fds, 2, 1000);
            if (prc < 0) break;
            if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) break;
            if (fds[0].revents & POLLIN) {
                int client = accept(listen_fd, NULL, NULL);
                if (client >= 0) {
                    char req[1024];
                    ssize_t rlen = recv(client, req, sizeof(req) - 1, 0);
                    if (rlen > 0) {
                        req[rlen] = '\0';
                        const char *reply = kMockHttpResp;
                        size_t reply_len = sizeof(kMockHttpResp) - 1;
                        if (strstr(req, "/login") != NULL) {
                            reply = kMockRateLimitResp;
                            reply_len = sizeof(kMockRateLimitResp) - 1;
                        }
                        (void)send(client, reply, reply_len, 0);
                    }
                    close(client);
                }
            }
        }
        close(pipe_fds[0]);
        close(listen_fd);
        _exit(0);
    }

    close(listen_fd);
    close(pipe_fds[0]);
    mock->pid = pid;
    mock->stop_write_fd = pipe_fds[1];
    mock->port = port;
    return 0;
}

static inline void test_http_mock_stop(test_http_mock_t *mock) {
    if (!mock) return;
    if (mock->stop_write_fd >= 0) {
        close(mock->stop_write_fd);
        mock->stop_write_fd = -1;
    }
    if (mock->pid > 0) {
        int status = 0;
        (void)waitpid(mock->pid, &status, 0);
        mock->pid = -1;
    }
    mock->port = 0;
}

#endif /* RICO_TEST_HTTP_MOCK_H */
