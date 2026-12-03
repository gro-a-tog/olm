/* How the library's functions are exported. A program that links the
 * static library may define OLM_STATIC_DEFINE, as with libolm. */
#ifndef OLM_EXPORT_H
#define OLM_EXPORT_H

#ifdef OLM_STATIC_DEFINE
#  define OLM_EXPORT
#  define OLM_NO_EXPORT
#else
#  ifndef OLM_EXPORT
#    if defined(_WIN32)
#      define OLM_EXPORT __declspec(dllimport)
#    else
#      define OLM_EXPORT __attribute__((visibility("default")))
#    endif
#  endif
#  ifndef OLM_NO_EXPORT
#    if defined(_WIN32)
#      define OLM_NO_EXPORT
#    else
#      define OLM_NO_EXPORT __attribute__((visibility("hidden")))
#    endif
#  endif
#endif

#ifndef OLM_DEPRECATED
#  if defined(_MSC_VER)
#    define OLM_DEPRECATED __declspec(deprecated)
#  else
#    define OLM_DEPRECATED __attribute__((__deprecated__))
#  endif
#endif

#ifndef OLM_DEPRECATED_EXPORT
#  define OLM_DEPRECATED_EXPORT OLM_EXPORT OLM_DEPRECATED
#endif

#ifndef OLM_DEPRECATED_NO_EXPORT
#  define OLM_DEPRECATED_NO_EXPORT OLM_NO_EXPORT OLM_DEPRECATED
#endif

#endif /* OLM_EXPORT_H */
