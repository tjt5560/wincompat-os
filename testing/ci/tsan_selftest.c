/* SPDX-License-Identifier: MIT
 * TSan self-test for testing/ci/tsan.sh: proves the TSan job really detects a data race (mode
 * "race" must be reported) and does not cry wolf on correctly locked code (mode "clean").
 * Build: cc -O1 -g -fsanitize=thread -pthread tsan_selftest.c -o tsan_selftest */
#include <pthread.h>
#include <stdio.h>
#include <string.h>

static long counter;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static int locked;

static void *worker(void *arg)
{
    (void)arg;
    for (int i = 0; i < 20000; i++) {
        if (locked) pthread_mutex_lock(&mu);
        counter++;
        if (locked) pthread_mutex_unlock(&mu);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    pthread_t t[2];
    if (argc != 2 || (strcmp(argv[1], "race") && strcmp(argv[1], "clean"))) {
        fprintf(stderr, "usage: tsan_selftest race|clean\n");
        return 2;
    }
    locked = !strcmp(argv[1], "clean");
    for (int i = 0; i < 2; i++) pthread_create(&t[i], NULL, worker, NULL);
    for (int i = 0; i < 2; i++) pthread_join(t[i], NULL);
    printf("tsan_selftest %s: counter=%ld\n", argv[1], counter);
    return 0;
}
