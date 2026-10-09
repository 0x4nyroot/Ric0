#ifndef RUNNER_ARENA_H
#define RUNNER_ARENA_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define RUNNER_DEFAULT_ARENA_SIZE (4 * 1024 * 1024) // 4 MB

typedef struct {
    uint8_t *buffer;
    size_t offset;
    size_t capacity;
    bool is_dynamic;
} memory_arena_t;

void arena_init_static(memory_arena_t *arena, uint8_t *backing_buffer, size_t capacity);
bool arena_init_dynamic(memory_arena_t *arena, size_t capacity);
void* arena_alloc(memory_arena_t *arena, size_t size);
void arena_destroy_and_wipe(memory_arena_t *arena);

#endif // RUNNER_ARENA_H
