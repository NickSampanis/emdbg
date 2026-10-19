#ifndef DBGENG_IMAGE_H
#define DBGENG_IMAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dbg.h"

#define IMAGE_PATTERN_SIZE 16u

typedef struct image_pattern {
    uint32_t rva;
    uint8_t  bytes[IMAGE_PATTERN_SIZE];
} image_pattern;

typedef struct image_match {
    uint64_t         offset;
    uint32_t         rva;
    uint64_t         vaddr;
    uint32_t         alignment;
    dbg_image_format format;
} image_match;

typedef struct byte_pattern {
    const uint8_t *bytes;
    const uint8_t *wildcard;
    uint32_t       len;
} byte_pattern;

int        image_match_bytes(IN const uint8_t *data, IN size_t size, IN const byte_pattern *pattern,
                             OUT image_match *matches, IN int max);

#define IMAGE_MAX_NOTES 4

typedef struct image_header {
    dbg_image_format format;
    uint64_t         base_delta;
    uint64_t         link_base;
    uint64_t         size;
    uint32_t         debug_rva;
    uint32_t         debug_size;
    uint32_t         exception_rva;
    uint32_t         exception_size;
    uint64_t         fingerprint;
    uint32_t         note_count;
    uint64_t         note_vaddr[IMAGE_MAX_NOTES];
    uint64_t         note_size[IMAGE_MAX_NOTES];
} image_header;

bool       image_parse_header(IN const uint8_t *data, IN size_t size, OUT image_header *header);
bool       image_debug_record(IN const uint8_t *entries, IN size_t size, OUT uint32_t *record_rva,
                              OUT uint32_t *record_size);
bool       image_codeview_path(IN const uint8_t *record, IN size_t size, OUT char *path,
                               IN size_t cap);
bool       image_build_id(IN const uint8_t *notes, IN size_t size, OUT uint8_t *id, IN uint32_t cap,
                          OUT uint32_t *id_len);

dbg_status image_find_patterns(IN dbg_ctx *dbg, IN const char *path, IN const uint8_t *data,
                               IN size_t size, IN const sym_module *module,
                               IN OUT image_pattern *patterns);

#endif
