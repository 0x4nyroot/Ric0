#ifndef SERVER_H
#define SERVER_H

#include <stdint.h>

int start_server(uint16_t port);

/*
 * ── V2-1.4.3: Graceful Shutdown Sinyal API'si ──
 */
int server_is_shutdown_requested(void);
void server_request_shutdown(void);

#endif /* SERVER_H */
