#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libNeoAppleArchive.h>
#include "CShortcutSign.h"

static uint8_t *read_file(const char *path, size_t *size) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "cannot open %s\n", path);
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long length = ftell(fp);
    if (length < 0) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    uint8_t *buffer = malloc((size_t)length ? (size_t)length : 1);
    if (!buffer) {
        fclose(fp);
        return NULL;
    }
    if (length && fread(buffer, 1, (size_t)length, fp) != (size_t)length) {
        free(buffer);
        fclose(fp);
        return NULL;
    }
    fclose(fp);
    *size = (size_t)length;
    return buffer;
}

static int write_file(const char *path, const void *data, size_t size) {
    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return -1;
    }
    int ok = size == 0 || fwrite(data, 1, size, fp) == size;
    fclose(fp);
    return ok ? 0 : -1;
}

static size_t parse_uint32_le(const uint8_t *p) {
    return (size_t)p[0] | ((size_t)p[1] << 8) | ((size_t)p[2] << 16) | ((size_t)p[3] << 24);
}

static int cmd_gen(const char *keyPath, const char *leafPath, const char *rootPath) {
    void *key = NULL, *leaf = NULL, *root = NULL;
    size_t keySize = 0, leafSize = 0, rootSize = 0;
    if (shorts_create_identity(&key, &keySize, &leaf, &leafSize, &root, &rootSize) != 0) {
        fprintf(stderr, "identity generation failed\n");
        return 1;
    }
    int failed = write_file(keyPath, key, keySize) ||
                 write_file(leafPath, leaf, leafSize) ||
                 write_file(rootPath, root, rootSize);
    shorts_free(key);
    shorts_free(leaf);
    shorts_free(root);
    return failed ? 1 : 0;
}

static int cmd_sign(const char *keyPath, const char *authPath, const char *plistPath, const char *outPath) {
    size_t keySize = 0, authSize = 0, plistSize = 0;
    uint8_t *key = read_file(keyPath, &keySize);
    uint8_t *auth = read_file(authPath, &authSize);
    uint8_t *plist = read_file(plistPath, &plistSize);
    if (!key || !auth || !plist) {
        free(key);
        free(auth);
        free(plist);
        return 1;
    }
    if (keySize != 97 || authSize == 0 || plistSize == 0) {
        fprintf(stderr, "invalid test inputs\n");
        free(key);
        free(auth);
        free(plist);
        return 1;
    }

    void *out = NULL;
    size_t outSize = 0;
    int status = shorts_sign(plist, plistSize, key, keySize, auth, authSize, &out, &outSize);
    free(key);
    free(auth);
    free(plist);
    if (status != 0 || !out || outSize < 12) {
        fprintf(stderr, "signing failed\n");
        free(out);
        return 1;
    }
    uint8_t *signedBytes = out;
    if (memcmp(signedBytes, "AEA1", 4) != 0) {
        fprintf(stderr, "signed output has wrong magic\n");
        shorts_free(out);
        return 1;
    }

    /* The embedded template has 256 segments of 1 MiB and 40-byte headers. */
    const size_t segmentsPerCluster = 256;
    const size_t headerSize = 40;
    size_t headersStart = authSize + 0x13c;
    if (headersStart + segmentsPerCluster * headerSize > outSize) {
        fprintf(stderr, "signed output is too small for cluster headers\n");
        shorts_free(out);
        return 1;
    }
    size_t usedSegments = 0;
    int seenUnused = 0;
    for (size_t i = 0; i < segmentsPerCluster; i++) {
        const uint8_t *header = signedBytes + headersStart + i * headerSize;
        size_t compressed = parse_uint32_le(header + 4);
        if (compressed) {
            if (seenUnused) {
                fprintf(stderr, "non-contiguous segment headers\n");
                shorts_free(out);
                return 1;
            }
            usedSegments++;
        } else {
            seenUnused = 1;
            for (size_t j = 0; j < headerSize; j++) {
                if (header[j] != 0) {
                    fprintf(stderr, "unused segment header %zu is not zeroed\n", i);
                    shorts_free(out);
                    return 1;
                }
            }
        }
    }
    if (usedSegments == 0) {
        fprintf(stderr, "no segment headers were written\n");
        shorts_free(out);
        return 1;
    }
    size_t hmacStart = headersStart + segmentsPerCluster * headerSize;
    if (hmacStart + 32 + usedSegments * 32 > outSize) {
        fprintf(stderr, "signed output is too small for segment HMACs\n");
        shorts_free(out);
        return 1;
    }
    for (size_t i = 32 + usedSegments * 32; i < 32 + segmentsPerCluster * 32; i++) {
        if (signedBytes[hmacStart + i] != 0) {
            fprintf(stderr, "unused segment HMAC slot %zu is not zeroed\n", i / 32);
            shorts_free(out);
            return 1;
        }
    }

    int failed = write_file(outPath, out, outSize);
    shorts_free(out);
    return failed ? 1 : 0;
}

static int cmd_extract(const char *signedPath, const char *outPath) {
    size_t signedSize = 0;
    uint8_t *signedBytes = read_file(signedPath, &signedSize);
    if (!signedBytes) {
        return 1;
    }
    void *out = NULL;
    size_t outSize = 0;
    int status = shorts_extract(signedBytes, signedSize, &out, &outSize);
    free(signedBytes);
    if (status != 0 || !out) {
        fprintf(stderr, "extraction failed\n");
        free(out);
        return 1;
    }
    int failed = write_file(outPath, out, outSize);
    shorts_free(out);
    return failed ? 1 : 0;
}

static int try_aea_bytes(const uint8_t *data, size_t size) {
    void *out = NULL;
    size_t outSize = 0;
    if (shorts_extract(data, size, &out, &outSize) == 0) {
        shorts_free(out);
    }
    return 0;
}

static int try_aar_bytes(const uint8_t *data, size_t size) {
    NeoAAArchivePlain archive = neo_aa_archive_plain_create_with_encoded_data(size, (uint8_t *)data);
    if (archive) {
        neo_aa_archive_plain_destroy_nozero(archive);
    }
    return 0;
}

static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static size_t build_profile0(uint8_t *buf, size_t capacity,
                             uint32_t checksumAlgorithm, uint32_t segmentsPerCluster,
                             uint32_t orig0, uint32_t comp0, size_t trailingBytes) {
    size_t headerAndRoot = 12 + 128 + 32 + 144;
    size_t segHeaderSize = 8 + 32;
    if (segmentsPerCluster > 16) {
        return 0;
    }
    size_t clusterHeaders = (size_t)segmentsPerCluster * segHeaderSize;
    size_t clusterMacs = 32 * (1 + (size_t)segmentsPerCluster);
    size_t total = headerAndRoot + clusterHeaders + clusterMacs + trailingBytes;
    if (total > capacity) {
        return 0;
    }
    memset(buf, 0, total);
    memcpy(buf, "AEA1", 4);
    buf[4] = 0; /* profile 0 */
    /* bytes 8..11 authDataSize = 0 */
    size_t root = 12 + 128 + 32;
    /* root header starts 0x40 bytes into the 0x90 salt/root area */
    size_t rootHeader = root + 0x40;
    uint32_t segmentSize = 1048576;
    uint8_t *p = buf + rootHeader + 16;
    memcpy(p, &segmentSize, 4);
    memcpy(p + 4, &segmentsPerCluster, 4);
    buf[rootHeader + 24] = 'e';
    buf[rootHeader + 25] = (uint8_t)checksumAlgorithm;
    if (segmentsPerCluster) {
        uint8_t *segHeader = buf + headerAndRoot;
        memcpy(segHeader, &orig0, 4);
        memcpy(segHeader + 4, &comp0, 4);
    }
    return total;
}

static int cmd_malformed(const char *validSignedPath) {
    uint8_t small[64];
    memset(small, 0, sizeof(small));
    memcpy(small, "AEA1", 4);
    for (size_t len = 0; len <= 11; len++) {
        try_aea_bytes(small, len);
    }

    uint8_t header[12] = {'A', 'E', 'A', '1', 0, 0, 0, 0, 0, 0, 0, 0};
    try_aea_bytes(header, sizeof(header));

    uint32_t authSizes[] = {0xffffffffu, 0x7fffffffu, 0x00ffffffu, 1, 0xff, 0};
    for (size_t i = 0; i < sizeof(authSizes) / sizeof(authSizes[0]); i++) {
        uint8_t hunt[64];
        memset(hunt, 0, sizeof(hunt));
        memcpy(hunt, header, 12);
        memcpy(hunt + 8, &authSizes[i], 4);
        for (size_t len = 12; len <= sizeof(hunt); len += 13) {
            try_aea_bytes(hunt, len);
        }
    }

    uint8_t crafted[4096];
    size_t n;
    n = build_profile0(crafted, sizeof(crafted), 3, 1, 10, 4, 4);
    if (n) try_aea_bytes(crafted, n);
    n = build_profile0(crafted, sizeof(crafted), 255, 1, 10, 4, 4);
    if (n) try_aea_bytes(crafted, n);
    n = build_profile0(crafted, sizeof(crafted), 2, 0, 10, 4, 4);
    if (n) try_aea_bytes(crafted, n);
    n = build_profile0(crafted, sizeof(crafted), 2, 1, 0x40000000u, 4, 1024);
    if (n) {
        /* Truncated segment data: compressedSize exceeds remaining bytes. */
        try_aea_bytes(crafted, n - 1024 + 1);
    }
    n = build_profile0(crafted, sizeof(crafted), 2, 1, 16, 100, 4);
    if (n) {
        /* compressedSize exceeds the bytes left in the file. */
        try_aea_bytes(crafted, n);
    }
    n = build_profile0(crafted, sizeof(crafted), 2, 2, 0xffffffffu, 1, 2);
    if (n) try_aea_bytes(crafted, n);
    n = build_profile0(crafted, sizeof(crafted), 2, 1, 8, 8, 8);
    if (n) try_aea_bytes(crafted, n);

    uint8_t badAar[256];
    memset(badAar, 0, sizeof(badAar));
    memcpy(badAar, "AA01", 4);
    try_aar_bytes(badAar, 4);
    badAar[4] = 6;
    badAar[5] = 0;
    try_aar_bytes(badAar, 6);
    badAar[4] = 100; /* declared size > buffer */
    try_aar_bytes(badAar, 8);
    badAar[4] = 10;
    memcpy(badAar + 6, "PAT?", 4); /* truncated field key */
    try_aar_bytes(badAar, 10);
    /* 'P' string field with 2-byte length reaching past the header. */
    uint8_t strAar[32];
    memset(strAar, 0, sizeof(strAar));
    memcpy(strAar, "AA01", 4);
    strAar[4] = 12;
    memcpy(strAar + 6, "PAT", 3);
    strAar[9] = 'P';
    strAar[10] = 0xff;
    strAar[11] = 0xff;
    try_aar_bytes(strAar, 12);
    /* 'A' blob field with a huge blob length. */
    uint8_t blobAar[32];
    memset(blobAar, 0, sizeof(blobAar));
    memcpy(blobAar, "AA01", 4);
    blobAar[4] = 12;
    memcpy(blobAar + 6, "DAT", 3);
    blobAar[9] = 'A';
    blobAar[10] = 0xff;
    blobAar[11] = 0xff;
    try_aar_bytes(blobAar, 12);

    /* Deterministic random fuzzing. */
    uint32_t rng = 0x5eed1234u;
    uint8_t fuzz[1024];
    size_t validSize = 0;
    uint8_t *valid = validSignedPath ? read_file(validSignedPath, &validSize) : NULL;
    for (int iter = 0; iter < 4000; iter++) {
        size_t len = xorshift32(&rng) % sizeof(fuzz);
        for (size_t i = 0; i < len; i++) {
            fuzz[i] = (uint8_t)(xorshift32(&rng) & 0xff);
        }
        if (iter % 2 == 0 && len >= 4) {
            memcpy(fuzz, (iter % 4 == 0) ? "AEA1" : "AA01", 4);
        }
        if (valid && validSize > 16 && (iter % 3 == 0)) {
            size_t copyLen = 12 + (xorshift32(&rng) % (sizeof(fuzz) - 12));
            if (copyLen > validSize) copyLen = validSize;
            memcpy(fuzz, valid, copyLen);
            len = copyLen;
            int flips = 1 + (int)(xorshift32(&rng) % 8);
            for (int f = 0; f < flips; f++) {
                fuzz[xorshift32(&rng) % len] ^= (uint8_t)(1u << (xorshift32(&rng) % 8));
            }
        }
        if (len >= 4 && memcmp(fuzz, "AA01", 4) == 0) {
            try_aar_bytes(fuzz, len);
        } else {
            try_aea_bytes(fuzz, len);
        }
    }
    free(valid);
    printf("malformed-input tests passed\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[1], "gen") == 0) {
        return cmd_gen(argv[2], argv[3], argv[4]);
    }
    if (argc == 6 && strcmp(argv[1], "sign") == 0) {
        return cmd_sign(argv[2], argv[3], argv[4], argv[5]);
    }
    if (argc == 4 && strcmp(argv[1], "extract") == 0) {
        return cmd_extract(argv[2], argv[3]);
    }
    if (argc == 3 && strcmp(argv[1], "malformed") == 0) {
        return cmd_malformed(argv[2]);
    }
    fprintf(stderr,
            "usage: core_test gen key leaf root | sign key auth plist out | "
            "extract signed out | malformed signed\n");
    return 2;
}
