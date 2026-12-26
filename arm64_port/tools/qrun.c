#include <stdio.h>

extern void qemu_init(int argc, char **argv);
extern int qemu_main_loop(void);
extern void qemu_cleanup(int status);

int main(int argc, char **argv) {
    qemu_init(argc, argv);
    int r = qemu_main_loop();
    qemu_cleanup(r);
    return r;
}
