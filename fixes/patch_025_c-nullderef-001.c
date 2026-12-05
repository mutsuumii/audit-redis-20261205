# Missing NULL check after allocation
# CWE-476 | Severity: HIGH
# File: deps/jemalloc/test/unit/zero_realloc_abort.c line 16

**Risk:** Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
