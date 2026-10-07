#include "../../include/commands.h"
#include "../../include/config.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

#ifdef _WIN32
    #define POPEN _popen
    #define PCLOSE _pclose
#else
    #define POPEN popen
    #define PCLOSE pclose
#endif

/* Tüm komutları tutacağımız küresel dizi */
cmd_entry_t registered_commands[MAX_COMMANDS];

/* ========== BUILT-IN KOMUTLAR ========== */

static int cmd_help(const char *args, char *output, size_t output_size) {

    (void)args;

    int offset = 0;
    offset += snprintf(output + offset, output_size - offset, "Commands :\n");

    for (int i = 0; i < MAX_COMMANDS; i++) {
        if (registered_commands[i].name != NULL) {
            offset += snprintf(output + offset, output_size - offset,
                              "  %-12s %s\n",
                              registered_commands[i].name,
                              registered_commands[i].description);
        }
    }
    return 0;
}
 
// sistem bilgisi kontrolü 

static int cmd_sysinfo(const char *args, char *output, size_t output_size) {
    (void)args;

    char hostname[256] = {0};
    gethostname(hostname, sizeof(hostname));

    snprintf(output, output_size,
             "SYSINFO :\n"
             "Hostname : %s\n"
             "User: %s\n"
             "Os  : %s\n",
             hostname,
             #ifdef _WIN32
             getenv("USERNAME") ? getenv("USERNAME") : "Unknown",
             "Windows"
             #else
             getenv("USER") ? getenv("USER") : "Unknown",
             "Linux/POSIX"
             #endif
    );
    return 0;
}

// shell komutu 
// sistemde komut çalıştırmak için
static int cmd_shell(const char *args, char *output, size_t output_size) {

    if (args == NULL || strlen(args) == 0) {
        snprintf(output, output_size, "Usage: shell <command>");
        return -1;
    }

    FILE *fp = POPEN(args, "r");
    if (!fp) {
        snprintf(output, output_size, "Command could not be executed: %s", args);
        return -1;
    }

    size_t bytes_read = fread(output, 1, output_size - 1, fp);
    output[bytes_read] = '\0';
    PCLOSE(fp);
    return 0;
}
// process list kontrolü

static int cmd_proclist(const char *args, char *output, size_t output_size) {
    (void)args;
#ifdef _WIN32
    FILE *fp = POPEN("tasklist", "r");
#else
    FILE *fp = POPEN("ps aux","r");
#endif
    if (!fp){
          snprintf(output, output_size, "Could not retrieve the transaction list");
        return -1;
    }

    size_t bytes_read = fread(output, 1, output_size - 1, fp);
    output[bytes_read] = '\0';
    PCLOSE(fp);
    return 0;

}
   
// Linux için ss kullanıyoruz windows için netstat

static int cmd_netstat(const char *args, char *output, size_t output_size) {
    (void)args;
#ifdef _WIN32
    FILE *fp = POPEN("netstat -ano", "r");
#else
    FILE *fp = POPEN("ss -tuln", "r");
#endif
    if (!fp) {
        snprintf(output, output_size, "Could not retrieve network info");
        return -1;
    }
    size_t bytes_read = fread(output, 1, output_size - 1, fp);
    output[bytes_read] = '\0';
    PCLOSE(fp);
    return 0;
}

static int cmd_exit(const char *args, char *output, size_t output_size) {
    (void)args;
    snprintf(output, output_size, "EXIT");
    return 0;
}




/* ========== MOTOR FONKSİYONLARI ========== */

/* Diziyi başlangıçta temizler, sonra komutları kaydeder */
void cmd_init(void) {
    for (int i = 0; i < MAX_COMMANDS; i++) {
        registered_commands[i].name = NULL;
        registered_commands[i].description = NULL;
        registered_commands[i].handler = NULL;
    }

    /* Komutları kaydet — döngünün DIŞINDA, bir kere çalışır */
    cmd_register("help",     "Show command list",        cmd_help);
    cmd_register("sysinfo",  "Show system info",         cmd_sysinfo);
#if ENABLE_COMMANDS
    cmd_register("shell",    "Execute shell command",    cmd_shell);
    cmd_register("proclist", "List running processes",   cmd_proclist);
    cmd_register("netstat",  "Show network connections", cmd_netstat);
#endif
    cmd_register("exit",     "Close connection",         cmd_exit);
}

int cmd_register(const char *name, const char *desc, cmd_handler_t handler) {

    if (name == NULL || handler == NULL) {
        return -1; /* Gecersiz arguman */
    }
    /* Dizide bos yer ara (name = NULL olan ilk yer) */
    for (int i = 0; i < MAX_COMMANDS; i++) {
        if (registered_commands[i].name == NULL) {
            registered_commands[i].name = name;
            registered_commands[i].description = desc;
            registered_commands[i].handler = handler;
            return 0; /* Basariyla kaydedildi */
        }
    }
    return -1; /* Hata: Dizi dolu (MAX_COMMANDS asildi) */
}

/* Gelen string'i parse edip ilgili komutu çalıştırır */
int cmd_execute(const char *input, char *output, size_t output_size) {
    if (input == NULL || output == NULL) return -1;

    char cmd_name[64] = {0};
    const char *args = "";

    /* İlk boşluğu bul, örn: "shell ls -la" */
    const char *space_pos = strchr(input, ' ');

    if (space_pos != NULL) {
        /* Boşluk var, demek ki argüman var */
        size_t name_len = space_pos - input;
        if (name_len >= sizeof(cmd_name)) {
            name_len = sizeof(cmd_name) - 1;
        }
        strncpy(cmd_name, input, name_len);
        args = space_pos + 1; /* Boşluktan sonrası argümanlar */
    } else {
        /* Boşluk yok, demek ki sadece komut adı var (örn: "sysinfo") */
        strncpy(cmd_name, input, sizeof(cmd_name) - 1);
    }

    /* Komutu dizide ara */
    for (int i = 0; i < MAX_COMMANDS; i++) {
        if (registered_commands[i].name != NULL) {
            /* Eğer isimler eşleşiyorsa fonksiyonu çalıştır */
            if (strcmp(registered_commands[i].name, cmd_name) == 0) {
                return registered_commands[i].handler(args, output, output_size);
            }
        }
    }

    /* Döngü bitti ama komut bulunamadıysa: */
    snprintf(output, output_size, "Error: Unknown command '%s'", cmd_name);
    return -1;
}