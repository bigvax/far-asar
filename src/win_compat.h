#ifndef FAR_ASAR_WIN_COMPAT_H
#define FAR_ASAR_WIN_COMPAT_H
/* MinGW-w64/UCRT64: UTF-8 internally, UTF-16 at the Windows filesystem boundary. */
#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <bcrypt.h>
#include <io.h>
#include <direct.h>
#include <process.h>
#include <sys/stat.h>
#include <wchar.h>

#ifndef F_OK
#define F_OK 0
#endif
#undef PATH_MAX
#define PATH_MAX 131072

static void win_error(DWORD e) {
    switch (e) {
        case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: errno = ENOENT; break;
        case ERROR_ALREADY_EXISTS: case ERROR_FILE_EXISTS: errno = EEXIST; break;
        case ERROR_ACCESS_DENIED: case ERROR_SHARING_VIOLATION: errno = EACCES; break;
        case ERROR_DELETE_PENDING: errno = EBUSY; break;
        case ERROR_DIRECTORY: errno = ENOTDIR; break;
        case ERROR_NOT_ENOUGH_MEMORY: case ERROR_OUTOFMEMORY: errno = ENOMEM; break;
        case ERROR_FILENAME_EXCED_RANGE: errno = ENAMETOOLONG; break;
        default: errno = EIO; break;
    }
}

static wchar_t *win_decode(const char *s, UINT cp) {
    DWORD flags = cp == CP_UTF8 ? MB_ERR_INVALID_CHARS : 0;
    int n = MultiByteToWideChar(cp, flags, s, -1, NULL, 0);
    if (!n) { errno = EINVAL; return NULL; }
    wchar_t *w = malloc((size_t)n * sizeof(*w));
    if (!w) return NULL;
    if (!MultiByteToWideChar(cp, flags, s, -1, w, n)) { free(w); errno = EINVAL; return NULL; }
    return w;
}

static char *win_encode(const wchar_t *w, UINT cp) {
    BOOL used = FALSE;
    DWORD flags = cp == CP_UTF8 ? WC_ERR_INVALID_CHARS : WC_NO_BEST_FIT_CHARS;
    BOOL *pused = cp == CP_UTF8 ? NULL : &used;
    int n = WideCharToMultiByte(cp, flags, w, -1, NULL, 0, NULL, pused);
    if (!n || used) { errno = EINVAL; return NULL; }
    char *s = malloc((size_t)n);
    if (!s) return NULL;
    if (!WideCharToMultiByte(cp, flags, w, -1, s, n, NULL, pused) || used) {
        free(s); errno = EINVAL; return NULL;
    }
    return s;
}

static void win_slashes(char *s) {
    for (; *s; ++s) if (*s == '\\') *s = '/';
}

static wchar_t *win_path(const char *p) {
    wchar_t *w = win_decode(p, CP_UTF8);
    if (w) for (wchar_t *q = w; *q; ++q) if (*q == L'/') *q = L'\\';
    return w;
}

static FILE *win_fopen(const char *p, const char *mode) {
    wchar_t *w = win_path(p), *m = win_decode(mode, CP_UTF8);
    FILE *f = w && m ? _wfopen(w, m) : NULL;
    free(w); free(m); return f;
}

/* Represent a reparse point as a symlink, including Windows junctions. */
#define ASAR_S_LINK 0120000
#define ASAR_S_DIR  0040000
#define ASAR_S_REG  0100000
#undef S_ISDIR
#undef S_ISREG
#undef S_ISLNK
#define S_ISDIR(m) (((m) & 0170000) == ASAR_S_DIR)
#define S_ISREG(m) (((m) & 0170000) == ASAR_S_REG)
#define S_ISLNK(m) (((m) & 0170000) == ASAR_S_LINK)
struct win_stat { int st_mode; int64_t st_size; };
static void win_fillstat(struct win_stat *s, DWORD attr, DWORD hi, DWORD lo) {
    s->st_mode = attr & FILE_ATTRIBUTE_REPARSE_POINT ? ASAR_S_LINK :
                 attr & FILE_ATTRIBUTE_DIRECTORY ? ASAR_S_DIR | 0755 : ASAR_S_REG | 0644;
    s->st_size = (int64_t)(((uint64_t)hi << 32) | lo);
}
static int win_stat(const char *p, struct win_stat *s) {
    wchar_t *w = win_path(p);
    if (!w) return -1;
    WIN32_FILE_ATTRIBUTE_DATA d;
    BOOL ok = GetFileAttributesExW(w, GetFileExInfoStandard, &d);
    DWORD e = GetLastError(); free(w);
    if (!ok) { win_error(e); return -1; }
    win_fillstat(s, d.dwFileAttributes, d.nFileSizeHigh, d.nFileSizeLow); return 0;
}
static int win_fstat(int fd, struct win_stat *s) {
    BY_HANDLE_FILE_INFORMATION d;
    if (!GetFileInformationByHandle((HANDLE)_get_osfhandle(fd), &d)) {
        win_error(GetLastError()); return -1;
    }
    win_fillstat(s, d.dwFileAttributes, d.nFileSizeHigh, d.nFileSizeLow); return 0;
}
static int win_access(const char *p, int mode) {
    (void)mode; struct win_stat s; return win_stat(p, &s);
}
static char *win_realpath(const char *p, char *unused) {
    (void)unused;
    wchar_t *w = win_path(p);
    if (!w) return NULL;
    HANDLE h = CreateFileW(w, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    DWORD e = GetLastError(); free(w);
    if (h == INVALID_HANDLE_VALUE) { win_error(e); return NULL; }
    DWORD n = GetFinalPathNameByHandleW(h, NULL, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!n) { e = GetLastError(); CloseHandle(h); win_error(e); return NULL; }
    wchar_t *b = malloc(((size_t)n + 1) * sizeof(*b));
    if (!b) { CloseHandle(h); return NULL; }
    DWORD got = GetFinalPathNameByHandleW(h, b, n + 1, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    e = GetLastError(); CloseHandle(h);
    if (!got || got > n) { free(b); win_error(e); return NULL; }
    const wchar_t *s = b;
    if (wcsncmp(b, L"\\\\?\\UNC\\", 8) == 0) { b[6] = L'\\'; s = b + 6; }
    else if (wcsncmp(b, L"\\\\?\\", 4) == 0) s = b + 4;
    char *r = win_encode(s, CP_UTF8); free(b);
    if (r) win_slashes(r);
    return r;
}
static char *win_getcwd(char *buf, size_t cap) {
    DWORD n = GetCurrentDirectoryW(0, NULL);
    if (!n) { win_error(GetLastError()); return NULL; }
    wchar_t *w = malloc((size_t)n * sizeof(*w));
    if (!w) return NULL;
    DWORD got = GetCurrentDirectoryW(n, w);
    if (!got || got >= n) { free(w); errno = EIO; return NULL; }
    char *s = win_encode(w, CP_UTF8); free(w);
    if (!s) return NULL;
    if (strlen(s) >= cap) { free(s); errno = ERANGE; return NULL; }
    win_slashes(s); strcpy(buf, s); free(s); return buf;
}
static int win_mkdir(const char *p, int mode) {
    (void)mode; wchar_t *w = win_path(p); if (!w) return -1;
    BOOL ok = CreateDirectoryW(w, NULL); DWORD e = GetLastError(); free(w);
    if (!ok) { win_error(e); return -1; } return 0;
}
static int win_rmdir(const char *p) {
    wchar_t *w = win_path(p); if (!w) return -1;
    BOOL ok = RemoveDirectoryW(w); DWORD e = GetLastError(); free(w);
    if (!ok) { win_error(e); return -1; } return 0;
}
static int win_unlink(const char *p) {
    wchar_t *w = win_path(p); if (!w) return -1;
    DWORD a = GetFileAttributesW(w);
    BOOL ok = a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) &&
              (a & FILE_ATTRIBUTE_REPARSE_POINT) ? RemoveDirectoryW(w) : DeleteFileW(w);
    DWORD e = GetLastError(); free(w);
    if (!ok) { win_error(e); return -1; } return 0;
}
static int win_rename(const char *a, const char *b) {
    wchar_t *wa = win_path(a), *wb = win_path(b);
    if (!wa || !wb) { free(wa); free(wb); return -1; }
    BOOL ok = MoveFileExW(wa, wb, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    DWORD e = GetLastError(); free(wa); free(wb);
    if (!ok) { win_error(e); return -1; } return 0;
}
/* Windows ACLs are not POSIX permission bits. Leave inherited ACLs intact. */
static int win_fchmod(int fd, int mode) { (void)fd; (void)mode; return 0; }
static int win_chmod(const char *p, int mode) { (void)p; (void)mode; return 0; }

struct dirent { char d_name[1024]; };
typedef struct { HANDLE handle; WIN32_FIND_DATAW data; bool first; struct dirent ent; } DIR;
static DIR *win_opendir(const char *p) {
    wchar_t *w = win_path(p); if (!w) return NULL;
    size_t n = wcslen(w); wchar_t *pattern = malloc((n + 3) * sizeof(*pattern));
    if (!pattern) { free(w); return NULL; }
    wcscpy(pattern, w); wcscat(pattern, L"\\*"); free(w);
    DIR *d = calloc(1, sizeof(*d));
    if (!d) { free(pattern); return NULL; }
    d->handle = FindFirstFileW(pattern, &d->data); DWORD e = GetLastError(); free(pattern);
    if (d->handle == INVALID_HANDLE_VALUE) { free(d); win_error(e); return NULL; }
    d->first = true; return d;
}
static struct dirent *win_readdir(DIR *d) {
    if (!d->first && !FindNextFileW(d->handle, &d->data)) {
        DWORD e = GetLastError(); if (e != ERROR_NO_MORE_FILES) win_error(e); else errno = 0;
        return NULL;
    }
    d->first = false;
    char *s = win_encode(d->data.cFileName, CP_UTF8);
    if (!s) return NULL;
    if (strlen(s) >= sizeof(d->ent.d_name)) { free(s); errno = ENAMETOOLONG; return NULL; }
    strcpy(d->ent.d_name, s); free(s); return &d->ent;
}
static int win_closedir(DIR *d) { FindClose(d->handle); free(d); return 0; }

static int win_random_suffix(char *p) {
    static const char chars[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    unsigned char rnd[6];
    size_t n = strlen(p);
    if (n < 6 || BCryptGenRandom(NULL, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        errno = EIO; return -1;
    }
    for (size_t i = 0; i < 6; i++) p[n - 6 + i] = chars[rnd[i] % 62];
    return 0;
}
static int win_mkstemp(char *p) {
    for (int i = 0; i < 100; ++i) {
        if (win_random_suffix(p) != 0) return -1;
        wchar_t *w = win_path(p); if (!w) return -1;
        int fd = _wopen(w, _O_CREAT | _O_EXCL | _O_RDWR | _O_BINARY | _O_NOINHERIT,
                        _S_IREAD | _S_IWRITE); free(w);
        if (fd >= 0 || errno != EEXIST) return fd;
    }
    errno = EEXIST; return -1;
}
static char *win_mkdtemp(char *p) {
    for (int i = 0; i < 100; ++i) {
        if (win_random_suffix(p) != 0) return NULL;
        if (win_mkdir(p, 0700) == 0) return p;
        if (errno != EEXIST) return NULL;
    }
    errno = EEXIST; return NULL;
}
/* Writers wait to open the path, so nobody waits on a handle to a deleted lock. */
static HANDLE win_archive_lock(const char *archive) {
    const char suffix[] = ".far-asar.lock";
    char *p = malloc(strlen(archive) + sizeof(suffix));
    if (!p) return INVALID_HANDLE_VALUE;
    strcpy(p, archive); strcat(p, suffix);
    wchar_t *w = win_path(p);
    free(p);
    if (!w) return INVALID_HANDLE_VALUE;

    const ULONGLONG deadline = GetTickCount64() + 300000; /* five minutes */
    HANDLE h;
    for (;;) {
        h = CreateFileW(w, GENERIC_READ | GENERIC_WRITE | DELETE, 0, NULL,
                        OPEN_ALWAYS, FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        if (h != INVALID_HANDLE_VALUE) break;
        DWORD e = GetLastError();
        /* A file marked for deletion can also report access denied. */
        if ((e != ERROR_SHARING_VIOLATION && e != ERROR_DELETE_PENDING &&
             e != ERROR_ACCESS_DENIED) || GetTickCount64() >= deadline) {
            free(w);
            win_error(e);
            return INVALID_HANDLE_VALUE;
        }
        Sleep(50);
    }
    free(w);

    BY_HANDLE_FILE_INFORMATION d;
    if (!GetFileInformationByHandle(h, &d)) {
        DWORD e = GetLastError();
        CloseHandle(h);
        win_error(e);
        return INVALID_HANDLE_VALUE;
    }
    if ((d.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
        d.nFileSizeHigh || d.nFileSizeLow) {
        CloseHandle(h);
        errno = EACCES;
        return INVALID_HANDLE_VALUE;
    }

    FILE_DISPOSITION_INFO disposition = {TRUE};
    if (!SetFileInformationByHandle(h, FileDispositionInfo, &disposition, sizeof(disposition))) {
        DWORD e = GetLastError();
        CloseHandle(h);
        win_error(e);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}
static bool win_same_path(const char *a, const char *b) {
    wchar_t *wa = win_path(a), *wb = win_path(b);
    bool same = wa && wb && CompareStringOrdinal(wa, -1, wb, -1, TRUE) == CSTR_EQUAL;
    free(wa); free(wb); return same;
}
static int win_asprintf(char **p, const char *fmt, ...) {
    va_list a, b; va_start(a, fmt); va_copy(b, a);
    int n = vsnprintf(NULL, 0, fmt, a); va_end(a);
    if (n < 0) { va_end(b); return -1; }
    *p = malloc((size_t)n + 1);
    if (!*p) { va_end(b); return -1; }
    int r = vsnprintf(*p, (size_t)n + 1, fmt, b); va_end(b);
    if (r < 0) { free(*p); *p = NULL; } return r;
}
static char *win_strtok_r(char *s, const char *delim, char **save) {
    if (!s) s = *save;
    if (!s) return NULL;
    s += strspn(s, delim);
    if (!*s) { *save = s; return NULL; }
    char *end = s + strcspn(s, delim);
    if (*end) *end++ = 0;
    *save = end; return s;
}

#undef strdup
#undef stat
#undef fstat
#undef fileno
#undef fdopen
#undef getcwd
#undef mkdir
#undef rmdir
#undef unlink
#undef access
#undef close
#undef getpid
#undef fseeko
#undef fsync
#undef asprintf
#undef strtok_r
#define strdup _strdup
#define fopen win_fopen
#define stat win_stat
#define lstat win_stat
#define fstat win_fstat
#define access win_access
#define realpath win_realpath
#define getcwd win_getcwd
#define mkdir win_mkdir
#define rmdir win_rmdir
#define unlink win_unlink
#define rename win_rename
#define fchmod win_fchmod
#define chmod win_chmod
#define opendir win_opendir
#define readdir win_readdir
#define closedir win_closedir
#define mkstemp win_mkstemp
#define mkdtemp win_mkdtemp
#define fseeko _fseeki64
#define fsync _commit
#define fileno _fileno
#define fdopen _fdopen
#define close _close
#define getpid _getpid
#define asprintf win_asprintf
#define strtok_r win_strtok_r
#endif
