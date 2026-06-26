#ifndef COMMON_UTILITIES_H
#define COMMON_UTILITIES_H

#define COMMON_CAT_(a, b) a##b
#define COMMON_CAT(a, b) COMMON_CAT_(a, b)
#define COMMON_COMPILE_TIME_ASSERT(expr, tag) \
    _Static_assert((expr), #tag)

#ifndef MIN
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif
#ifndef arraysize
#define arraysize(a) (sizeof(a) / sizeof((a)[0]))
#endif

#endif
