/*
 * Rric00 Evidence-Driven Security Validation Platform
 * E2E Standalone C Probe Test Harness Runner
 *
 * Dynamically loads and executes native C validation probes adhering strictly
 * to the 5-phase deterministic lifecycle, zero-residue guarantees, and
 * fail-closed guardrails defined in GEMINI.md.
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <dlfcn.h>
#include "rico_probe.h"

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <probe_so_path> <probe_symbol_name> [params_json]\n", argv[0]);
        fprintf(stderr, "Example: %s /tmp/libappsec_101.so g_probe_appsec_101_saml_xsw '{\"target_host\":\"127.0.0.1\"}'\n", argv[0]);
        return 2;
    }

    const char *so_path = argv[1];
    const char *symbol_name = argv[2];
    const char *params_json = (argc > 3 && argv[3] != NULL && argv[3][0] != '\0') ? argv[3] : "{}";

    /* 1. Dynamic library load */
    void *handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "[-] dlopen failed for '%s': %s\n", so_path, dlerror());
        return 3;
    }

    /* 2. Resolve probe symbol */
    const rico_probe_def_t *def = (const rico_probe_def_t *)dlsym(handle, symbol_name);
    if (!def) {
        fprintf(stderr, "[-] dlsym failed to locate '%s' in '%s': %s\n", symbol_name, so_path, dlerror());
        dlclose(handle);
        return 4;
    }

    /* 3. Initialize execution context */
    rico_probe_ctx_t ctx;
    int init_rc = rico_probe_init_ctx(&ctx, def, params_json, NULL);
    if (init_rc != RICO_PROBE_OK) {
        fprintf(stderr, "[-] rico_probe_init_ctx failed with error code: %d\n", init_rc);
        dlclose(handle);
        return 5;
    }

    /* 4. Execute standard 5-phase lifecycle */
    int exec_rc = rico_probe_execute_lifecycle(&ctx);

    /* 5. Format and emit structured JSON result */
    char out_json[16384] = {0};
    int fmt_rc = rico_probe_format_result_json(&ctx, out_json, sizeof(out_json));
    if (fmt_rc == RICO_PROBE_OK) {
        printf("%s\n", out_json);
    } else {
        printf("{\"error\":\"failed_to_format_result\",\"exec_rc\":%d,\"status\":\"%s\"}\n",
               exec_rc, ctx.status_str ? ctx.status_str : "UNKNOWN");
    }

    /* 6. Enforce zero residue and secure context teardown */
    rico_probe_secure_cleanup(&ctx);
    dlclose(handle);

    return (exec_rc == RICO_PROBE_OK) ? 0 : 1;
}
