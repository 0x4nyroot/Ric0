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
int cmd_register(const char *name, const char *desc, cmd_handler_t handler){

   if(name == NULL || handler == NULL){
    return -1;/* Gecersiz arguman */
   } 
   /* Dizide bos yer ara (name = NULL olan ilk yer) */
   for(int i =0;i<MAX_COMMANDS;i++){

    if(registered_commands[i].name == NULL){
        registered_commands[i].name = name;
        registered_commands[i].description = desc;
        registered_commands[i].handler = handler;
        return 0; /* Basariyla kaydedildi */
    }
   }
   return -1;  /* Hata: Dizi dolu (MAX_COMMANDS asildi) */
}