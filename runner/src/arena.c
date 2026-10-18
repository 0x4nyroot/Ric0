#include "arena.h"
#include "cleanup.h"
#include <stdlib.h>

void arena_init_static(memory_arena_t *arena, uint8_t *backing_buffer, size_t capacity) {
    if (!arena) return;
    arena->buffer = backing_buffer;
    arena->offset = 0;
    arena->capacity = capacity;
    arena->is_dynamic = false;
}

bool arena_init_dynamic(memory_arena_t *arena, size_t capacity) {
    if (!arena) return false;
    arena->buffer = (uint8_t *)calloc(1, capacity);
    if (!arena->buffer) return false;
    arena->offset = 0;
    arena->capacity = capacity;
    arena->is_dynamic = true;
    return true;
}

void* arena_alloc(memory_arena_t *arena, size_t size) {
    if (!arena || !arena->buffer || size == 0) {
        return NULL;
    }
    // Integer overflow protection & capacity bounds
    if (size > arena->capacity - arena->offset) {
        return NULL;
    }
    // 8-byte alignment
    size_t aligned_size = (size + 7) & ~((size_t)7);
    if (aligned_size > arena->capacity - arena->offset) {
        return NULL;
    }
    void *ptr = &arena->buffer[arena->offset];
    arena->offset += aligned_size;
    return ptr;
}

void arena_destroy_and_wipe(memory_arena_t *arena) {
    if (!arena || !arena->buffer) return;
    secure_wipe(arena->buffer, arena->capacity);
    if (arena->is_dynamic) {
        free(arena->buffer);
        arena->buffer = NULL;
    }
    arena->offset = 0;
    arena->capacity = 0;
}
