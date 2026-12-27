/*
 * Snoolie K, (c) 2024-2025.
 * extract libshortcutsign functions
 *
 * Adapted from libshortcutsign (MIT License). See Licenses/libshortcutsign.txt.
*/

#ifndef libshortcutsign_extract_h
#define libshortcutsign_extract_h

#include <inttypes.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

uint8_t *extract_signed_shortcut_buffer(uint8_t *signedShortcut, size_t signedShortcutSize, size_t *unsignedShortcutSize);
uint8_t *extract_signed_shortcut_buffer_aar(uint8_t *signedShortcut, size_t signedShortcutSize, size_t *aarSize);

#ifdef __cplusplus
}
#endif

#endif /* libshortcutsign_extract_h */
