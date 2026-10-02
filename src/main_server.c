#include "../include/platform.h"
#include "../include/config.h"
#include "server/server.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char *argv[])
{
    uint16_t port = DEFAULT_PORT;

    /* Dışarıdan port girilirse onu kullan (örn: ./server 8080) */
    if (argc > 1) {
        port = (uint16_t)atoi(argv[1]);
    }

    log_init();

    if (platform_init() != 0) {
        log_cleanup();
        return 1;
    }

    LOG_INFO("v%s is starting... (Port: %d)", VERSION_STRING, port);

    start_server(port);

    platform_cleanup();
    log_cleanup();
    return 0;
}
