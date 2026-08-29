#include "../../include/commands.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* Tüm komutları tutacağımız küresel dizi */
cmd_entry_t registered_commands[MAX_COMMANDS];

/* Diziyi başlangıçta temizler (içi çöp dolu olmasın diye) */
void cmd_init(void) {
    for (int i = 0; i < MAX_COMMANDS; i++) {
        registered_commands[i].name = NULL;
        registered_commands[i].description = NULL;
        registered_commands[i].handler = NULL;
    }
}