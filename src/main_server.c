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

    if (platform_init() != 0) {
        return 1;
    }

    LOG_INFO("v%s baslatiliyor... (Port: %d)", VERSION_STRING, port);

    start_server(port);

    platform_cleanup();
    return 0;
}
