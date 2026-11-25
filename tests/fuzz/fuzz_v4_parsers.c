#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include "rico_probe_v4.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0) {
        return 0;
    }

    rico_asn1_tlv_t tlv;
    (void)rico_asn1_parse_tlv(data, size, &tlv);

    int32_t krb_err = 0;
    (void)rico_krb5_parse_err(data, size, &krb_err);

    uint32_t ntlm_flags = 0;
    bool has_ti = false;
    (void)rico_ntlm_parse_challenge(data, size, &ntlm_flags, &has_ti);

    bool has_dacl = false;
    uint16_t ace_count = 0;
    (void)rico_ldap_parse_sd(data, size, &has_dacl, &ace_count);

    bool has_san = false, has_eku = false;
    size_t tbs_len = 0;
    (void)rico_x509_parse_eku_san(data, size, &has_san, &has_eku, &tbs_len);

    rico_pe_audit_info_t pe;
    rico_probe_elf_info_t elf;
    (void)rico_pe_elf_audit(data, size, &pe, &elf);

    return 0;
}

#ifndef LIBFUZZER_STANDALONE
int main(int argc, char **argv) {
    if (argc < 2) {
        const uint8_t sample[] = {0x30, 0x03, 0x02, 0x01, 0x05};
        return LLVMFuzzerTestOneInput(sample, sizeof(sample));
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 1;
    uint8_t buf[65536];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    return LLVMFuzzerTestOneInput(buf, n);
}
#endif
