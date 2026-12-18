/* Synthetic ELF for the sealed local verifier transport, not a Happy build. */
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "version") == 0 && strcmp(argv[2], "--json") == 0) {
        puts("{\"goos\":\"linux\",\"goarch\":\"amd64\","
             "\"revision\":\"4444444444444444444444444444444444444444\","
             "\"source\":\"clean\"}");
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "docker-pair-recovery-project-state") == 0 &&
        getchar() == 'x' && getchar() == EOF) {
        puts("{\"fixture\":\"projected\"}");
        return 0;
    }
    return 3;
}
