#include "nt/nt_image_fetch.h"
#include "pe/pe_format.h"

#include <curl/curl.h>
#include <openssl/evp.h>
#include <zlib.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef _WIN32
#include <direct.h>
#define LWK_MKDIR(path, mode) _mkdir(path)
#else
#define LWK_MKDIR(path, mode) mkdir(path, mode)
#endif

#define WINBINDEX_URL "https://winbindex.m417z.com/data/by_filename_compressed/ntoskrnl.exe.json.gz"
#define SYMSRV_ROOT "https://msdl.microsoft.com/download/symbols/ntoskrnl.exe/"
#define MAX_METADATA (64u * 1024u * 1024u)

typedef struct { unsigned char* data; size_t size, capacity; } BUFFER;
typedef struct {
    char sha256[65];
    char version[64];
    uint32_t timestamp;
    uint32_t image_size;
    int valid;
} NT_RECORD;

static size_t collect_cb(void* ptr, size_t size, size_t nmemb, void* opaque) {
    BUFFER* b = (BUFFER*)opaque;
    size_t n = size * nmemb;
    if (n > MAX_METADATA - b->size) return 0;
    if (b->size + n > b->capacity) {
        size_t cap = b->capacity ? b->capacity * 2 : 65536;
        while (cap < b->size + n) cap *= 2;
        unsigned char* p = (unsigned char*)realloc(b->data, cap);
        if (!p) return 0;
        b->data = p; b->capacity = cap;
    }
    memcpy(b->data + b->size, ptr, n); b->size += n;
    return n;
}

static size_t file_cb(void* ptr, size_t size, size_t nmemb, void* opaque) {
    return fwrite(ptr, size, nmemb, (FILE*)opaque);
}

static int fetch_url(const char* url, size_t timeout, size_t (*cb)(void*, size_t, size_t, void*), void* out) {
    CURL* curl = curl_easy_init();
    if (!curl) return -1;
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 8L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 20L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)timeout);
    curl_easy_setopt(curl, CURLOPT_FAILONERROR, 1L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "lwk-runtime/1.0");
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, out);
    CURLcode rc = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    return rc == CURLE_OK ? 0 : -1;
}

static int json_string(const char* begin, const char* end, const char* key,
                       char* out, size_t out_size) {
    char needle[96];
    int n = snprintf(needle, sizeof(needle), "\"%s\":\"", key);
    const char* p = begin;
    if (n < 0 || (size_t)n >= sizeof(needle)) return -1;
    while ((p = strstr(p, needle)) && p < end) {
        p += n; size_t i = 0;
        while (p < end && *p != '"' && i + 1 < out_size) {
            if (*p == '\\' && p + 1 < end) ++p;
            out[i++] = *p++;
        }
        if (p < end && *p == '"') { out[i] = 0; return 0; }
    }
    return -1;
}

static int json_u32(const char* begin, const char* end, const char* key, uint32_t* out) {
    char needle[96]; int n = snprintf(needle, sizeof(needle), "\"%s\":", key);
    const char* p = begin;
    if (n < 0 || (size_t)n >= sizeof(needle)) return -1;
    while ((p = strstr(p, needle)) && p < end) {
        char* q = NULL; unsigned long v = strtoul(p + n, &q, 0);
        if (q != p + n && q <= end && v <= UINT32_MAX) { *out = (uint32_t)v; return 0; }
        p += n;
    }
    return -1;
}

static int numeric_version(const char* s, unsigned v[4]) {
    return sscanf(s, "%u.%u.%u.%u", &v[0], &v[1], &v[2], &v[3]) == 4;
}

static int newer_version(const unsigned a[4], const unsigned b[4]) {
    for (unsigned i = 0; i < 4; ++i) {
        if (a[i] != b[i]) return a[i] > b[i];
    }
    return 0;
}

static int record_is_windows11(const char* begin, const char* end) {
    const char* p = strstr(begin, "\"windowsVersions\"");
    if (!p || p >= end) return 0;
    p = strchr(p, '{');
    if (!p || p >= end) return 0;
    const char* q = p;
    while ((q = strstr(q, "\"11-")) && q < end) {
        const char* close = strchr(q + 1, '"');
        if (close && close < end && strncmp(q + 1, "insider-", 8) != 0) return 1;
        q += 4;
    }
    return 0;
}

static const char* json_object_end(const char* open, const char* limit) {
    int depth = 0, string = 0, escape = 0;
    for (const char* p = open; p < limit; ++p) {
        if (string) {
            if (escape) escape = 0;
            else if (*p == '\\') escape = 1;
            else if (*p == '"') string = 0;
        } else if (*p == '"') string = 1;
        else if (*p == '{') ++depth;
        else if (*p == '}' && --depth == 0) return p + 1;
    }
    return NULL;
}

static int select_record(const unsigned char* data, size_t size, NT_RECORD* best) {
    const char* text = (const char*)data;
    const char* p = text;
    unsigned best_v[4] = {0};
    while ((p = strstr(p, "\"sha256\":\"")) != NULL) {
        const char* start = p;
        while (start > text && start[-1] != '{') --start;
        const char* versions = strstr(p, "\"windowsVersions\"");
        const char* version_object = versions ? strchr(versions, '{') : NULL;
        const char* end = version_object ? json_object_end(version_object, text + size) : NULL;
        if (!end) break;
        char sha[65], version[64], signing[16]; uint32_t machine, timestamp, image_size;
        unsigned v[4];
        int ok_sha = json_string(start, end, "sha256", sha, sizeof(sha)) == 0;
        int ok_version = json_string(start, end, "version", version, sizeof(version)) == 0;
        int ok_signing = json_string(start, end, "signingStatus", signing, sizeof(signing)) == 0;
        int ok_machine = json_u32(start, end, "machineType", &machine) == 0;
        int ok_timestamp = json_u32(start, end, "timestamp", &timestamp) == 0;
        int ok_size = json_u32(start, end, "virtualSize", &image_size) == 0;
        if (ok_sha && ok_version && ok_signing && ok_machine && ok_timestamp && ok_size &&
            machine == 34404 && strcmp(signing, "Signed") == 0 &&
            record_is_windows11(start, end) && numeric_version(version, v) &&
            newer_version(v, best_v)) {
            memcpy(best_v, v, sizeof(best_v));
            strcpy(best->sha256, sha); strcpy(best->version, version);
            best->timestamp = timestamp; best->image_size = image_size; best->valid = 1;
        }
        p += 10;
    }
    return best->valid ? 0 : -1;
}

static int mkdirs(const char* path) {
    char tmp[PATH_MAX]; size_t n = strlen(path);
    if (n >= sizeof(tmp)) return -1;
    memcpy(tmp, path, n + 1);
    for (char* p = tmp + 1; *p; ++p) if (*p == '/') { *p = 0; LWK_MKDIR(tmp, 0755); *p = '/'; }
    return LWK_MKDIR(tmp, 0755) == 0 || errno == EEXIST ? 0 : -1;
}

static int path_with_suffix(char* out, size_t out_size, const char* base,
                            const char* suffix) {
    size_t base_len = strlen(base);
    size_t suffix_len = strlen(suffix);
    if (base_len >= out_size || suffix_len > out_size - base_len - 1) return -1;
    memcpy(out, base, base_len);
    memcpy(out + base_len, suffix, suffix_len + 1);
    return 0;
}

static int digest_file(const char* path, unsigned char digest[32]) {
    FILE* f = fopen(path, "rb"); if (!f) return -1;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new(); unsigned char buf[65536]; size_t n; unsigned len = 0;
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) { fclose(f); EVP_MD_CTX_free(ctx); return -1; }
    while ((n = fread(buf, 1, sizeof(buf), f)) != 0) EVP_DigestUpdate(ctx, buf, n);
    int ok = ferror(f) == 0 && EVP_DigestFinal_ex(ctx, digest, &len) == 1 && len == 32;
    EVP_MD_CTX_free(ctx); fclose(f); return ok ? 0 : -1;
}

static int validate_pe(const char* path, const NT_RECORD* r) {
    FILE* f = fopen(path, "rb"); if (!f) return -1;
    DOS_HEADER dos; NT_HEADERS64 nt; int ok = 0;
    if (fread(&dos, sizeof(dos), 1, f) == 1 && dos.e_magic == IMAGE_DOS_SIGNATURE &&
        dos.e_lfanew >= 0 && fseek(f, dos.e_lfanew, SEEK_SET) == 0 &&
        fread(&nt, sizeof(nt), 1, f) == 1 && nt.Signature == IMAGE_NT_SIGNATURE &&
        nt.FileHeader.Machine == 0x8664 && nt.OptionalHeader.Magic == 0x20B &&
        nt.FileHeader.TimeDateStamp == r->timestamp && nt.OptionalHeader.SizeOfImage == r->image_size)
        ok = 1;
    fclose(f); return ok ? 0 : -1;
}

static int atomic_copy_metadata(const char* path, const NT_RECORD* r) {
    char tmp[PATH_MAX]; FILE* f;
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    f = fopen(tmp, "w"); if (!f) return -1;
    fprintf(f, "{\"sha256\":\"%s\",\"version\":\"%s\",\"timestamp\":%u,\"SizeOfImage\":%u}\n",
            r->sha256, r->version, r->timestamp, r->image_size);
    if (fclose(f) != 0 || rename(tmp, path) != 0) { unlink(tmp); return -1; }
    return 0;
}

int lwk_nt_image_fetch(char* path, size_t path_size) {
    BUFFER compressed = {0}, json = {0}; NT_RECORD record = {0};
    const char* cache = getenv("XDG_CACHE_HOME"); const char* home = getenv("HOME");
    char root[PATH_MAX], dir[PATH_MAX], image[PATH_MAX], temp[PATH_MAX], url[512];
    unsigned char digest[32]; char hex[65]; int rc = -1;
    if (!cache || !*cache) { if (!home || !*home) return -1; cache = NULL; snprintf(root, sizeof(root), "%s/.cache/lwk/windows/ntoskrnl", home); }
    else snprintf(root, sizeof(root), "%s/lwk/windows/ntoskrnl", cache);
    if (mkdirs(root) != 0 || fetch_url(WINBINDEX_URL, 60, collect_cb, &compressed) != 0) goto out;
    { size_t capacity = compressed.size * 8 + 65536;
      json.data = malloc(capacity); if (!json.data) goto out;
      z_stream zs = {0}; zs.next_in = compressed.data; zs.avail_in = (uInt)compressed.size;
      if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) goto out;
      for (;;) {
          if (zs.total_out == capacity) { if (capacity >= MAX_METADATA) { inflateEnd(&zs); goto out; }
              capacity *= 2; json.data = realloc(json.data, capacity); if (!json.data) { inflateEnd(&zs); goto out; } }
          zs.next_out = json.data + zs.total_out; zs.avail_out = (uInt)(capacity - zs.total_out);
          int zrc = inflate(&zs, Z_NO_FLUSH);
          if (zrc == Z_STREAM_END) break;
          if (zrc != Z_OK) { inflateEnd(&zs); goto out; }
      }
      json.size = zs.total_out;
      inflateEnd(&zs);
    }
    if (select_record(json.data, json.size, &record) != 0) goto out;
    if (path_with_suffix(dir, sizeof(dir), root, "/") != 0 ||
        path_with_suffix(dir + strlen(dir), sizeof(dir) - strlen(dir),
                         record.sha256, "") != 0) goto out;
    if (path_with_suffix(image, sizeof(image), dir, "/ntoskrnl.exe") != 0) goto out;
    if (mkdirs(dir) != 0) goto out;
    if (access(image, R_OK) == 0 && digest_file(image, digest) == 0) {
        for (unsigned i = 0; i < 32; ++i) sprintf(hex + i * 2, "%02x", digest[i]);
        hex[64] = 0;
        if (strcmp(hex, record.sha256) == 0 && validate_pe(image, &record) == 0) goto publish;
    }
    snprintf(url, sizeof(url), "%s%08X%X/ntoskrnl.exe", SYMSRV_ROOT,
             record.timestamp, record.image_size);
    {
        char suffix[64];
        int suffix_len = snprintf(suffix, sizeof(suffix), "/.ntoskrnl.exe.tmp.%ld", (long)getpid());
        if (suffix_len < 0 || (size_t)suffix_len >= sizeof(suffix) ||
            path_with_suffix(temp, sizeof(temp), dir, suffix) != 0) goto out;
    }
    { FILE* f = fopen(temp, "wb"); if (!f || fetch_url(url, 180, file_cb, f) != 0) { if (f) fclose(f); unlink(temp); goto out; } fclose(f); }
    if (digest_file(temp, digest) != 0) { unlink(temp); goto out; }
    for (unsigned i = 0; i < 32; ++i) sprintf(hex + i * 2, "%02x", digest[i]);
    hex[64] = 0;
    if (strcmp(hex, record.sha256) != 0 || validate_pe(temp, &record) != 0 || rename(temp, image) != 0) { unlink(temp); goto out; }
publish:
    { char meta[PATH_MAX], current[PATH_MAX];
      if (path_with_suffix(meta, sizeof(meta), dir, "/metadata.json") != 0 ||
          path_with_suffix(current, sizeof(current), root, "/current.json") != 0) goto out;
      atomic_copy_metadata(meta, &record);
      atomic_copy_metadata(current, &record); }
    if (strlen(image) + 1 > path_size) goto out;
    strcpy(path, image);
    rc = 0;
out: free(compressed.data); free(json.data); return rc;
}
