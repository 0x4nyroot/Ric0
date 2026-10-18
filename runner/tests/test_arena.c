#include "arena.h"
#include <stdio.h>
#include <assert.h>
#include <string.h>

int main(void) {
    printf("[RUNNER TEST] Running memory arena tests...\n");

    uint8_t buffer[1024];
    memory_arena_t arena;
    arena_init_static(&arena, buffer, sizeof(buffer));

    // Test 1: Simple alloc
    void *p1 = arena_alloc(&arena, 64);
    assert(p1 != NULL);
    memset(p1, 0xAA, 64);

    // Test 2: 8-byte alignment
    void *p2 = arena_alloc(&arena, 13);
    assert(p2 != NULL);
    assert(((uintptr_t)p2 % 8) == 0);

    // Test 3: Overflow protection
    void *p_overflow = arena_alloc(&arena, 2048);
    assert(p_overflow == NULL); // Exceeds capacity

    // Test 4: Integer overflow protection (size_t near MAX)
    void *p_int_overflow = arena_alloc(&arena, (size_t)-1);
    assert(p_int_overflow == NULL);

    // Test 5: Destroy and secure wipe
    arena_destroy_and_wipe(&arena);
    assert(arena.offset == 0);
    for (size_t i = 0; i < sizeof(buffer); i++) {
        assert(buffer[i] == 0);
    }

    printf("  ✓ All memory arena tests passed successfully.\n");
    return 0;
}
