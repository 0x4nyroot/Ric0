#ifndef COMMANDS_H
#define COMMANDS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_COMMANDS 32


typedef int (*cmd_handler_t)(const char *args, char *output, size_t output_size);
typedef struct {
   const char *name; // komut adı
   const char *description; // Sistem bilgisi gösterir
   cmd_handler_t handler; // fonksiyon pointer'ı
} cmd_entry_t;

void cmd_init(void);
int cmd_register(const char *name, const char *desc, cmd_handler_t handler); // yeni komut ekler
int cmd_execute(const char *input, char *output, size_t output_size); // komutu bul ve çalıştır 
    

#endif
