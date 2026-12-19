#include <gcrypt.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (!gcry_check_version(NULL)) return 2;
    for (int i = 1; i < argc; ++i) {
        size_t n = strlen(argv[i]);
        size_t parsed = gcry_sexp_canon_len((const unsigned char *)argv[i], n, NULL, NULL);
        puts(n && parsed == n ? "valid" : "invalid");
    }
}
