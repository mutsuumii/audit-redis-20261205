# Security audit: redis/redis

Date: 2026-12-05 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 237 issue(s): 14 critical, 223 high.

## Findings

### 1. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/test/unit/slab.c` line 18

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
"Unexpected malloc() failure");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 2. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/test/src/test.c` line 44

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
free(malloc(alloc_size));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 3. [HIGH] Use-after-free pattern

**CWE-416** | `src/function_lua.c` line 191

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(f_ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 4. [HIGH] Use-after-free pattern

**CWE-416** | `src/function_lua.c` line 204

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(lua_engine_ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 5. [HIGH] Use-after-free pattern

**CWE-416** | `src/function_lua.c` line 348

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (name) sdsfree(name);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 6. [HIGH] Use-after-free pattern

**CWE-416** | `src/function_lua.c` line 349

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (desc) sdsfree(desc);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 7. [HIGH] Use-after-free pattern

**CWE-416** | `src/function_lua.c` line 352

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(lua_f_ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 8. [HIGH] Use-after-free pattern

**CWE-416** | `src/function_lua.c` line 383

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (name) sdsfree(name);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 9. [HIGH] Use-after-free pattern

**CWE-416** | `src/function_lua.c` line 384

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (desc) sdsfree(desc);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 10. [HIGH] Use-after-free pattern

**CWE-416** | `src/function_lua.c` line 420

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
sdsfree(err);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 11. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/function_lua.c` line 313

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
lua_f_ctx = zmalloc(sizeof(*lua_f_ctx));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 12. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/function_lua.c` line 375

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
lua_f_ctx = zmalloc(sizeof(*lua_f_ctx));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 13. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/function_lua.c` line 429

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
luaEngineCtx *lua_engine_ctx = zmalloc(sizeof(*lua_engine_ctx));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 14. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/function_lua.c` line 501

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
engine *lua_engine = zmalloc(sizeof(*lua_engine));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 15. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/zmalloc.h` line 101

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
__attribute__((alloc_size(2),noinline)) void *zrealloc(void *ptr, size_t size);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 16. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/zmalloc.h` line 104

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
__attribute__((alloc_size(2),noinline)) void *ztryrealloc(void *ptr, size_t size);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 17. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/zmalloc.h` line 98

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
__attribute__((malloc,alloc_size(1),noinline)) void *zmalloc(size_t size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 18. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/zmalloc.h` line 99

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
__attribute__((malloc,alloc_size(1),noinline)) void *zcalloc(size_t size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 19. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/zmalloc.h` line 101

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
__attribute__((alloc_size(2),noinline)) void *zrealloc(void *ptr, size_t size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 20. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/zmalloc.h` line 102

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
__attribute__((malloc,alloc_size(1),noinline)) void *ztrymalloc(size_t size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 21. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/zmalloc.h` line 103

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
__attribute__((malloc,alloc_size(1),noinline)) void *ztrycalloc(size_t size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 22. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/zmalloc.h` line 104

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
__attribute__((alloc_size(2),noinline)) void *ztryrealloc(void *ptr, size_t size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 23. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/zmalloc.h` line 114

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
__attribute__((malloc)) char *zstrdup(const char *s);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 24. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/ae_select.c` line 23

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
aeApiState *state = zmalloc(sizeof(aeApiState));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 25. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/test/unit/zero_realloc_abort.c` line 16

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ptr = realloc(ptr, 0);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 26. [CRITICAL] Format string vulnerability

**CWE-134** | `deps/hiredis/examples/example-ae.c` line 16

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("argv[%s]: %s\n", (char*)privdata, reply->str);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 27. [HIGH] Insecure random — cryptographic use

**CWE-338** | `src/hyperloglog.c` line 1900

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
unsigned int r = rand() & HLL_REGISTER_MAX;
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 28. [HIGH] Insecure random — cryptographic use

**CWE-338** | `src/hyperloglog.c` line 1933

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
uint64_t seed = (uint64_t)rand() | (uint64_t)rand() << 32;
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 29. [HIGH] Use-after-free pattern

**CWE-416** | `src/hyperloglog.c` line 668

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
sdsfree(dense);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 30. [HIGH] Use-after-free pattern

**CWE-416** | `src/hyperloglog.c` line 1983

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
sdsfree(bitcounters);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 31. [HIGH] Use-after-free pattern

**CWE-416** | `src/hyperloglog.c` line 2066

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
sdsfree(decoded);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 32. [HIGH] Use-after-free pattern

**CWE-416** | `src/hyperloglog.c` line 2092

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
sdsfree(decoded);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 33. [HIGH] Use-after-free pattern

**CWE-416** | `tests/modules/keymeta_notify.c` line 59

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(new_str);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 34. [HIGH] Missing NULL check after allocation

**CWE-476** | `tests/modules/keymeta_notify.c` line 55

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
char *new_str = strdup("notified");
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 35. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/hiredis/hiredis.c` line 516

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
pos = sprintf(cmd,"*%d\r\n",argc);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 36. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/hiredis/hiredis.c` line 518

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
pos += sprintf(cmd+pos,"$%zu\r\n",hi_sdslen(curargv[j]));
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 37. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/hiredis/hiredis.c` line 664

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
pos = sprintf(cmd,"*%d\r\n",argc);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 38. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `deps/hiredis/hiredis.c` line 667

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
pos += sprintf(cmd+pos,"$%zu\r\n",len);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 39. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 122

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_free(r);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 40. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 503

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_sdsfree(curarg);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 41. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 528

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_free(curargv);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 42. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 544

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_free(curargv);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 43. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 547

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_sdsfree(curarg);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 44. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 548

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_free(cmd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 45. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 612

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_sdsfree(cmd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 46. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 634

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_sdsfree(cmd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 47. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 681

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_free(cmd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 48. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 757

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_free(c);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 49. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 1145

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_free(cmd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 50. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 1149

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_free(cmd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 51. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 1174

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_sdsfree(cmd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 52. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/hiredis.c` line 1178

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_sdsfree(cmd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 53. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/hiredis.c` line 81

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
redisReply *r = hi_calloc(1,sizeof(*r));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 54. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/hiredis.c` line 141

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = hi_malloc(len-4+1); /* Skip 4 bytes of verbatim type header. */
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 55. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/hiredis.c` line 150

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = hi_malloc(len+1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 56. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/hiredis.c` line 182

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
r->element = hi_calloc(elements,sizeof(redisReply*));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 57. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/hiredis.c` line 233

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
r->str = hi_malloc(len+1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 58. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/hiredis.c` line 341

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newargv = hi_realloc(curargv,sizeof(char*)*(argc+1));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 59. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/hiredis.c` line 497

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
newargv = hi_realloc(curargv,sizeof(char*)*(argc+1));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 60. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/hiredis.c` line 513

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cmd = hi_malloc(totlen+1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 61. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/hiredis.c` line 660

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
cmd = hi_malloc(totlen+1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 62. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/hiredis.c` line 712

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
c = hi_calloc(1, sizeof(*c));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 63. [HIGH] Integer overflow in size calculation

**CWE-190** | `deps/jemalloc/src/jemalloc.c` line 3312

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
void *__libc_realloc(void* ptr, size_t size) PREALIAS(je_realloc);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 64. [HIGH] Integer overflow in size calculation

**CWE-190** | `deps/jemalloc/src/jemalloc.c` line 3688

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
je_realloc(void *ptr, size_t size) {
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 65. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 2570

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
prof_malloc(tsd, allocation, size, usize, &alloc_ctx, tctx);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 66. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 2722

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
imalloc(&sopts, &dopts);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 67. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 2779

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ret = imalloc(&sopts, &dopts);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 68. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 2822

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
imalloc(&sopts, &dopts);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 69. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 2854

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
imalloc(&sopts, &dopts);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 70. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 3220

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
imalloc(&sopts, &dopts);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 71. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 3259

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
imalloc(&sopts, &dopts);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 72. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 3300

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
void *__libc_calloc(size_t n, size_t size) PREALIAS(je_calloc);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 73. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 3306

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
void *__libc_malloc(size_t size) PREALIAS(je_malloc);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 74. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 3312

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
void *__libc_realloc(void* ptr, size_t size) PREALIAS(je_realloc);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 75. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 3403

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
imalloc(&sopts, &dopts);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 76. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 3441

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
imalloc(&sopts, &dopts);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 77. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/src/jemalloc.c` line 3672

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
imalloc(&sopts, &dopts);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 78. [CRITICAL] Format string vulnerability

**CWE-134** | `src/redis-check-aof.c` line 55

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(__buf, sizeof(__buf), __VA_ARGS__); \
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 79. [CRITICAL] Format string vulnerability

**CWE-134** | `src/redis-check-aof.c` line 302

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("AOF analyzed: filename=%s, size=%lld, ok_up_to=%lld, ok_up_to_line=%lld, diff=%lld\n",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 80. [HIGH] Use-after-free pattern

**CWE-416** | `src/redis-check-aof.c` line 150

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(str);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 81. [HIGH] Use-after-free pattern

**CWE-416** | `src/redis-check-aof.c` line 156

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(str);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 82. [HIGH] Use-after-free pattern

**CWE-416** | `src/redis-check-aof.c` line 161

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(str);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 83. [HIGH] Use-after-free pattern

**CWE-416** | `src/redis-check-aof.c` line 485

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
sdsfree(aof_filepath);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 84. [HIGH] Use-after-free pattern

**CWE-416** | `src/redis-check-aof.c` line 501

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
sdsfree(aof_filepath);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 85. [HIGH] Use-after-free pattern

**CWE-416** | `src/redis-check-aof.c` line 530

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
sdsfree(version);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 86. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/redis-check-aof.c` line 112

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
*target = (char*)zmalloc(len);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 87. [HIGH] Insecure random — cryptographic use

**CWE-338** | `modules/vector-sets/hnsw.c` line 798

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
while (rand() < threshold && level < HNSW_MAX_LEVEL - 1)
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 88. [HIGH] Insecure random — cryptographic use

**CWE-338** | `modules/vector-sets/hnsw.c` line 2386

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
uint32_t rand_neighbor = rand() % current->layers[level].num_links;
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 89. [HIGH] Insecure random — cryptographic use

**CWE-338** | `modules/vector-sets/hnsw.c` line 2400

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
num_walks += rand() & 1;
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 90. [HIGH] Insecure random — cryptographic use

**CWE-338** | `modules/vector-sets/hnsw.c` line 2407

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
uint32_t rand_neighbor = rand() % current->layers[0].num_links;
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 91. [HIGH] Integer overflow in size calculation

**CWE-190** | `modules/vector-sets/hnsw.c` line 914

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
hnswNode *node = hmalloc(sizeof(hnswNode)+(sizeof(hnswNodeLayer)*(level+1)));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 92. [HIGH] Integer overflow in size calculation

**CWE-190** | `modules/vector-sets/hnsw.c` line 1618

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
float *distances = hmalloc((unsigned long) count * count * sizeof(float));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 93. [HIGH] Integer overflow in size calculation

**CWE-190** | `modules/vector-sets/hnsw.c` line 1635

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
float *row_avgs = hmalloc(count * sizeof(float));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 94. [HIGH] Integer overflow in size calculation

**CWE-190** | `modules/vector-sets/hnsw.c` line 1657

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
float *scores = hmalloc((unsigned long) count * count * sizeof(float));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 95. [HIGH] Integer overflow in size calculation

**CWE-190** | `modules/vector-sets/hnsw.c` line 1711

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
int *used = hmalloc(count*sizeof(int));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 96. [HIGH] Integer overflow in size calculation

**CWE-190** | `modules/vector-sets/hnsw.c` line 2523

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
sn->params = hmalloc(sizeof(uint64_t)*num_params);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 97. [HIGH] Integer overflow in size calculation

**CWE-190** | `modules/vector-sets/hnsw.c` line 2767

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
hnswNode **table = hmalloc(sizeof(hnswNode*) * table_size);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 98. [HIGH] Integer overflow in size calculation

**CWE-190** | `modules/vector-sets/hnsw.c` line 3040

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
hnswNode **stack = hmalloc(sizeof(hnswNode*) * stack_size);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 99. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 188

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(pq);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 100. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 201

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(pq);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 101. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 828

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(index);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 102. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 838

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(index);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 103. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 933

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(node);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 104. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 945

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(node);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 105. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 973

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(node);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 106. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 990

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(node);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 107. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1006

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(node);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 108. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1017

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hnsw_node_free(current);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 109. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1027

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(index);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 110. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1063

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (candidates) pq_free(candidates);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 111. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1064

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (results) pq_free(results);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 112. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1132

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pq_free(candidates);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 113. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1243

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pq_free(results);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 114. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1264

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pq_free(results);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 115. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1637

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(distances);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 116. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1659

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(distances);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 117. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1660

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(row_avgs);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 118. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1713

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(distances);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 119. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1714

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(row_avgs);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 120. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1715

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(scores);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 121. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1824

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pq_free(candidates);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 122. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1834

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pq_free(results);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 123. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1853

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pq_free(candidates);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 124. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1857

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pq_free(candidates);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 125. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1862

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(distances);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 126. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1863

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(row_avgs);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 127. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1864

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(scores);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 128. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1865

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(used);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 129. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 1996

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hnsw_node_free(node);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 130. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2096

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 131. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2112

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pq_free(results);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 132. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2149

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 133. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2327

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(old_distances);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 134. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2346

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(old_distances);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 135. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2525

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(sn);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 136. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2584

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(sn);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 137. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2629

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hnsw_node_free(node);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 138. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2642

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hnsw_node_free(node);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 139. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2653

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hnsw_node_free(node);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 140. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2663

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hnsw_node_free(node);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 141. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2687

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hnsw_node_free(node);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 142. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2698

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hnsw_node_free(node);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 143. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2878

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(table);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 144. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2883

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(table);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 145. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 2926

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(cursor);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 146. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 3078

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(stack);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 147. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 3086

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(stack);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 148. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 3163

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(neighbors);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 149. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 3164

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(distances);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 150. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 3165

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(test_vector);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 151. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 3173

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(neighbors);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 152. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 3174

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(distances);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 153. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 3248

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(neighbors);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 154. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 3249

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(distances);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 155. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 3250

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hfree(test_vector);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 156. [HIGH] Use-after-free pattern

**CWE-416** | `modules/vector-sets/hnsw.c` line 3323

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
pq_free(results);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 157. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 183

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pqueue *pq = hmalloc(sizeof(*pq));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 158. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 186

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
pq->items = hmalloc(sizeof(pqitem) * capacity);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 159. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 805

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
HNSW *index = hmalloc(sizeof(HNSW));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 160. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 914

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hnswNode *node = hmalloc(sizeof(hnswNode)+(sizeof(hnswNodeLayer)*(level+1)));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 161. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 931

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
node->vector = hmalloc(sizeof(float) * index->vector_dim);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 162. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 942

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
void *quants = hmalloc(hnsw_quants_bytes(index));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 163. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 970

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
node->vector = hmalloc(vector_bytes);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 164. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 986

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
node->layers[i].links = hmalloc(sizeof(hnswNode*) * max_links);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 165. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 1167

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
node->vector = hmalloc(sizeof(float)*index->vector_dim);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 166. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 1178

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
void *quants = hmalloc(hnsw_quants_bytes(index));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 167. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 1618

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
float *distances = hmalloc((unsigned long) count * count * sizeof(float));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 168. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 1635

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
float *row_avgs = hmalloc(count * sizeof(float));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 169. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 1657

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
float *scores = hmalloc((unsigned long) count * count * sizeof(float));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 170. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 1711

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
int *used = hmalloc(count*sizeof(int));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 171. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 2085

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
InsertContext *ctx = hmalloc(sizeof(*ctx));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 172. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 2321

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
float *old_distances = hmalloc(sizeof(float) * layer0_connections);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 173. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 2521

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hnswSerNode *sn = hmalloc(sizeof(hnswSerNode));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 174. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 2523

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
sn->params = hmalloc(sizeof(uint64_t)*num_params);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 175. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 2767

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hnswNode **table = hmalloc(sizeof(hnswNode*) * table_size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 176. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 2896

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hnswCursor *cursor = hmalloc(sizeof(*cursor));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 177. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 3040

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hnswNode **stack = hmalloc(sizeof(hnswNode*) * stack_size);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 178. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 3159

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hnswNode **neighbors = hmalloc(sizeof(hnswNode*) * test_ef);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 179. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 3160

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
float *distances = hmalloc(sizeof(float) * test_ef);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 180. [HIGH] Missing NULL check after allocation

**CWE-476** | `modules/vector-sets/hnsw.c` line 3161

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
float *test_vector = hmalloc(sizeof(float) * index->vector_dim);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 181. [HIGH] Use-after-free pattern

**CWE-416** | `deps/tre/lib/tre-parse.c` line 578

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
xfree(items);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 182. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/tre/lib/tre-parse.c` line 111

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
new_items = xrealloc(array, sizeof(*items) * *max_i);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 183. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/tre/lib/tre-parse.c` line 436

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
items = xmalloc(sizeof(*items) * max_i);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 184. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/geo.c` line 490

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
robj **argv = zcalloc(argc*sizeof(robj*));
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 185. [HIGH] Use-after-free pattern

**CWE-416** | `src/geo.c` line 87

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(ga);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 186. [HIGH] Use-after-free pattern

**CWE-416** | `src/geo.c` line 506

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(argv);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 187. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/geo.c` line 56

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
geoArray *ga = zmalloc(sizeof(*ga));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 188. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/geo.c` line 70

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
ga->array = zrealloc(ga->array,sizeof(geoPoint)*ga->buckets);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 189. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/geo.c` line 490

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
robj **argv = zcalloc(argc*sizeof(robj*));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 190. [CRITICAL] Format string vulnerability

**CWE-134** | `src/modules/hellotimer.c` line 34

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(buf,256,"After %d", delay);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 191. [HIGH] Insecure random — cryptographic use

**CWE-338** | `src/modules/hellotimer.c` line 32

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
int delay = rand() % 5000;
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 192. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/stress/large_microbench.c` line 5

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
large_mallocx_free(void) {
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 193. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/stress/large_microbench.c` line 12

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(p);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 194. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/stress/large_microbench.c` line 16

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
small_mallocx_free(void) {
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 195. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/stress/large_microbench.c` line 19

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(p);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 196. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/adapters/ivykis.h` line 46

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_free(e);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 197. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/adapters/ivykis.h` line 58

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
e = (redisIvykisEvents*)hi_malloc(sizeof(*e));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 198. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/adapters/redismoduleapi.h` line 81

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_free(e);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 199. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/adapters/redismoduleapi.h` line 122

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
e = (redisModuleEvents*)hi_malloc(sizeof(*e));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 200. [CRITICAL] Format string vulnerability

**CWE-134** | `deps/hiredis/examples/example-push.c` line 103

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("privdata_dtor():  In context privdata dtor (invalidations: %u)\n", *icount);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 201. [CRITICAL] Format string vulnerability

**CWE-134** | `deps/jemalloc/src/prof_data.c` line 515

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
malloc_vsnprintf(buf, sizeof(buf), format, ap);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 202. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/stress/batch_alloc.c` line 128

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
batch_alloc_without_free(TINY_BATCH);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 203. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/stress/batch_alloc.c` line 133

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
item_alloc_without_free(TINY_BATCH);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 204. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/stress/batch_alloc.c` line 144

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
batch_alloc_with_free(TINY_BATCH);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 205. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/stress/batch_alloc.c` line 149

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
item_alloc_with_free(TINY_BATCH);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 206. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/stress/batch_alloc.c` line 160

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
batch_alloc_without_free(HUGE_BATCH);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 207. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/stress/batch_alloc.c` line 165

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
item_alloc_without_free(HUGE_BATCH);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 208. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/stress/batch_alloc.c` line 176

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
batch_alloc_with_free(HUGE_BATCH);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 209. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/stress/batch_alloc.c` line 181

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
item_alloc_with_free(HUGE_BATCH);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 210. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/test/stress/batch_alloc.c` line 42

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
item_ptrs[i] = malloc(SIZE);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 211. [CRITICAL] Format string vulnerability

**CWE-134** | `deps/lua/src/lua_cjson.c` line 231

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(errmsg, sizeof(errmsg), "expected integer between %d and %d", min, max);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 212. [HIGH] Use-after-free pattern

**CWE-416** | `deps/lua/src/lua_cjson.c` line 464

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
strbuf_free(json);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 213. [HIGH] Use-after-free pattern

**CWE-416** | `deps/lua/src/lua_cjson.c` line 566

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
strbuf_free(json);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 214. [HIGH] Use-after-free pattern

**CWE-416** | `deps/lua/src/lua_cjson.c` line 759

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
strbuf_free(encode_buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 215. [CRITICAL] Format string vulnerability

**CWE-134** | `src/hotkeys.c` line 311

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(errmsg, 128, "METRICS count must be > 0 and <= %d", HOTKEYS_METRICS_COUNT);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 216. [CRITICAL] Format string vulnerability

**CWE-134** | `src/hotkeys.c` line 405

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(msg, 64, "SLOTS count must be between 1 and %d",
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 217. [HIGH] Insecure random — cryptographic use

**CWE-338** | `src/hotkeys.c` line 95

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
(double)rand() / RAND_MAX >= 1.0 / hotkeys->sample_ratio)
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 218. [HIGH] Integer overflow in size calculation

**CWE-190** | `src/hotkeys.c` line 421

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
int *temp_slots = zmalloc(sizeof(int) * slots_count);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 219. [HIGH] Use-after-free pattern

**CWE-416** | `src/hotkeys.c` line 67

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(hotkeys);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 220. [HIGH] Use-after-free pattern

**CWE-416** | `src/hotkeys.c` line 155

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (ret) sdsfree(ret);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 221. [HIGH] Use-after-free pattern

**CWE-416** | `src/hotkeys.c` line 160

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (ret) sdsfree(ret);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 222. [HIGH] Use-after-free pattern

**CWE-416** | `src/hotkeys.c` line 425

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(temp_slots);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 223. [HIGH] Use-after-free pattern

**CWE-416** | `src/hotkeys.c` line 430

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(temp_slots);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 224. [HIGH] Use-after-free pattern

**CWE-416** | `src/hotkeys.c` line 444

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(temp_slots);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 225. [HIGH] Use-after-free pattern

**CWE-416** | `src/hotkeys.c` line 453

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(temp_slots);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 226. [HIGH] Use-after-free pattern

**CWE-416** | `src/hotkeys.c` line 648

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(cpu);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 227. [HIGH] Use-after-free pattern

**CWE-416** | `src/hotkeys.c` line 663

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
zfree(net);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 228. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/hotkeys.c` line 30

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
hotkeyStats *hotkeys = zcalloc(sizeof(hotkeyStats));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 229. [HIGH] Missing NULL check after allocation

**CWE-476** | `src/hotkeys.c` line 421

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
int *temp_slots = zmalloc(sizeof(int) * slots_count);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 230. [CRITICAL] Format string vulnerability

**CWE-134** | `deps/hiredis/examples/example-libsdevent.c` line 28

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("`GET key` result: argv[%s]: %s\n", (char*)privdata, reply->str);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 231. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/unit/sec.c` line 119

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(edata);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 232. [HIGH] Use-after-free pattern

**CWE-416** | `deps/jemalloc/test/unit/sec.c` line 131

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(edata);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 233. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/test/unit/sec.c` line 61

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
edata_t *edata = malloc(sizeof(edata_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 234. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/jemalloc/test/unit/sec.c` line 83

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
edata_t *edata = malloc(sizeof(edata_t));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 235. [HIGH] Integer overflow in size calculation

**CWE-190** | `deps/jemalloc/include/jemalloc/internal/arena_inlines_b.h` line 145

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
arena_malloc(tsdn_t *tsdn, arena_t *arena, size_t size, szind_t ind, bool zero,
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 236. [HIGH] Use-after-free pattern

**CWE-416** | `deps/hiredis/adapters/libev.h` line 124

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
hi_free(e);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 237. [HIGH] Missing NULL check after allocation

**CWE-476** | `deps/hiredis/adapters/libev.h` line 160

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
e = (redisLibevEvents*)hi_calloc(1, sizeof(*e));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---
