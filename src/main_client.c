#include "../include/platform.h"
#include "../include/config.h"
#include "client/client.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char *argv[])
{
    const char *host = DEFAULT_HOST;
    uint16_t port = DEFAULT_PORT;

    /* Dışarıdan IP ve port girilirse onları kullan (örn: ./client 192.168.1.10 8080) */
    if (argc > 1) {
        host = argv[1];
    }
    if (argc > 2) {
        port = (uint16_t)atoi(argv[2]);
    }

    if (platform_init() != 0) {
        platform_mask_process(argc, argv, "[kworker/u4:2]");
        return 1;
    }
    LOG_INFO("v%s baslatiliyor... (Hedef: %s:%d)", VERSION_STRING, host, port);

    start_client(host, port);

    platform_cleanup();
    return 0;
}
