/* SPDX-License-Identifier: MIT
 * TSan self-test for testing/ci/tsan.sh: proves the TSan job really detects a data race (mode
 * "race" must be reported) and does not cry wolf on correctly locked code (mode "clean").
 * Build: cc -O1 -g -fsanitize=thread -pthread tsan_selftest.c -o tsan_selftest */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static long counter;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static int locked;

static void *worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 20000; i++) {
        if (locked && pthread_mutex_lock(&mu) != 0) {
            fprintf(stderr, "tsan_selftest: pthread_mutex_lock failed\n");
            abort();
        }
        counter++;
        if (locked && pthread_mutex_unlock(&mu) != 0) {
            fprintf(stderr, "tsan_selftest: pthread_mutex_unlock failed\n");
            abort();
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    pthread_t t[2];
    if (argc != 2 || argv == NULL || argv[1] == NULL ||
        (strcmp(argv[1], "race") != 0 && strcmp(argv[1], "clean") != 0)) {
        fprintf(stderr, "usage: tsan_selftest race|clean\n");
        return 2;
    }
    locked = (strcmp(argv[1], "clean") == 0);
    for (int i = 0; i < 2; i++) {
        if (pthread_create(&t[i], NULL, worker, NULL) != 0) {
            fprintf(stderr, "tsan_selftest: pthread_create failed\n");
            return 1;
        }
    }
    for (int i = 0; i < 2; i++) {
        if (pthread_join(t[i], NULL) != 0) {
            fprintf(stderr, "tsan_selftest: pthread_join failed\n");
            return 1;
        }
    }
    printf("tsan_selftest %s: counter=%ld\n", argv[1], counter);
    return 0;
}
