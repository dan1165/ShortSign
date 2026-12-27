/*
 * Snoolie K, (c) 2024-2025.
 * extract libshortcutsign functions
 *
 * Adapted from libshortcutsign (MIT License). See Licenses/libshortcutsign.txt.
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <inttypes.h>
#include "extract.h"
#include <libNeoAppleArchive.h>

__attribute__((visibility ("hidden"))) static uint8_t *unwrap_file_out_of_neo_aa_buffer(uint8_t *inputBuffer, const char *pathString, size_t bufferSize, size_t *outBufferSize) {
    NeoAAArchivePlain archive = neo_aa_archive_plain_create_with_encoded_data(bufferSize, inputBuffer);
    if (!archive) {
        fprintf(stderr, "Not enough free memory to allocate archive\n");
        return 0;
    }
    unsigned int i = 0;
    for (i = 0; i < (unsigned int)archive->itemCount; i++) {
        /*
         * We loop through all items to find the PAT field key.
         * The PAT field key will be what path the item is in the
         * archive. This also includes symlinks.
         */
        NeoAAArchiveItem item = archive->items[i];
        if (!item || !item->header) {
            continue;
        }
        NeoAAHeader header = item->header;
        int index = neo_aa_header_get_field_key_index(header, NEO_AA_FIELD_C("PAT"));
        if (index == -1) {
            continue;
        }
        /* If index is not -1, then header has PAT field key */
        char *patStr = neo_aa_header_get_field_key_string(header, index);
        if (!patStr) {
            printf("Could not get PAT entry in header\n");
            continue;
        }
        if (strncmp(pathString, patStr, strlen(pathString)) == 0) {
            free(patStr);
            /* Unwrap file */
            size_t blobSize = item->encodedBlobDataSize;
            if (blobSize && !item->encodedBlobData) {
                fprintf(stderr, "libshortcutsign: archive item has no data\n");
                neo_aa_archive_plain_destroy_nozero(archive);
                return 0;
            }
            uint8_t *buffer = malloc(blobSize ? blobSize : 1);
            if (!buffer) {
                fprintf(stderr, "Not enough free memory to unwrap file\n");
                neo_aa_archive_plain_destroy_nozero(archive);
                return 0;
            }
            if (blobSize) {
                memcpy(buffer, item->encodedBlobData, blobSize);
            }
            if (outBufferSize) {
                *outBufferSize = blobSize;
            }
            neo_aa_archive_plain_destroy_nozero(archive);
            return buffer;
        }
        free(patStr);
    }
    neo_aa_archive_plain_destroy_nozero(archive);
    printf("Could not find file at the specified path in the project.\n");
    return 0;
}

uint8_t *extract_signed_shortcut_buffer(uint8_t *signedShortcut, size_t signedShortcutSize, size_t *unsignedShortcutSize) {
    if (!signedShortcut || !signedShortcutSize) {
        return 0;
    }
    size_t aarSize = 0;
    uint8_t *aar = extract_signed_shortcut_buffer_aar(signedShortcut, signedShortcutSize, &aarSize);
    if (!aar) {
        fprintf(stderr, "libshortcutsign: failed to extract aar from aea\n");
        return 0;
    }

    /* Unwrap Shortcut.wflow from Apple Archive into buffer */

    uint8_t *unsignedShortcut = unwrap_file_out_of_neo_aa_buffer(aar, "Shortcut.wflow", aarSize, unsignedShortcutSize);
    free(aar);
    return unsignedShortcut;
}

uint8_t *extract_signed_shortcut_buffer_aar(uint8_t *signedShortcut, size_t signedShortcutSize, size_t *aarSize) {
    if (!signedShortcut || !signedShortcutSize || !aarSize) {
        return 0;
    }
    /* Extract aar from aea using libNeoAppleArchive */
    NeoAEAArchive aea = neo_aea_with_encoded_data_nocopy(signedShortcut, signedShortcutSize);
    if (!aea) {
        fprintf(stderr, "libshortcutsign: failed to allocate AEA\n");
        return 0;
    }
    uint8_t *aar = neo_aea_extract_data(aea, aarSize, 0, 0, 0, 0, 0, 0);
    neo_aea_destroy(aea);
    if (!aar || !*aarSize) {
        free(aar);
        fprintf(stderr, "libshortcutsign: failed to extract aar from aea\n");
        return 0;
    }
    return aar;
}
