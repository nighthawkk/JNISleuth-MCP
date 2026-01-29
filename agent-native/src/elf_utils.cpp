#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include "jnisleuth_agent.h"

#include <dlfcn.h>
#if defined(__linux__) || defined(__ANDROID__)
#include <link.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *extract_basename(const char *full_path) {
    if (!full_path) {
        return "libunknown.so";
    }
    const char *slash = strrchr(full_path, '/');
    return slash ? (slash + 1) : full_path;
}

#if defined(__linux__) || defined(__ANDROID__)
typedef struct {
    uintptr_t target_pc;
    JNISleuthModuleOffset *out_info;
    int found;
} PhdrSearchCtx;

static int phdr_match_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size;
    PhdrSearchCtx *ctx = (PhdrSearchCtx *)data;
    if (!info || !ctx || ctx->found) {
        return 0;
    }

    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD) {
            continue;
        }
        uintptr_t seg_start = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
        uintptr_t seg_end = seg_start + (uintptr_t)ph->p_memsz;
        if (ctx->target_pc >= seg_start && ctx->target_pc < seg_end) {
            ctx->out_info->base_addr = (uintptr_t)info->dlpi_addr;
            /* Convert runtime PC to exact ELF file offset using the matching PT_LOAD segment */
            ctx->out_info->fn_offset =
                (uintptr_t)ph->p_offset + (ctx->target_pc - seg_start);
            if (info->dlpi_name && info->dlpi_name[0] != '\0') {
                snprintf(
                    ctx->out_info->so_path,
                    sizeof(ctx->out_info->so_path),
                    "%s",
                    info->dlpi_name
                );
                snprintf(
                    ctx->out_info->so_name,
                    sizeof(ctx->out_info->so_name),
                    "%s",
                    extract_basename(info->dlpi_name)
                );
            }
            ctx->found = 1;
            return 1;
        }
    }
    return 0;
}
#endif /* defined(__linux__) || defined(__ANDROID__) */

static int resolve_via_proc_maps(uintptr_t target_pc, JNISleuthModuleOffset *out_info) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) {
        return -1;
    }

    char line[512];
    uintptr_t matched_start = 0;
    uintptr_t matched_file_off = 0;
    unsigned long matched_inode = 0;
    char matched_path[256];
    matched_path[0] = '\0';
    int found = 0;

    /* Pass 1: find the VMA containing target_pc */
    while (fgets(line, sizeof(line), fp)) {
        unsigned long start_addr = 0;
        unsigned long end_addr = 0;
        unsigned long file_off = 0;
        unsigned long inode = 0;
        char perms[8] = {0};
        char path_buf[256] = {0};

        int n = sscanf(
            line,
            "%lx-%lx %7s %lx %*s %lu %255[^\n]",
            &start_addr,
            &end_addr,
            perms,
            &file_off,
            &inode,
            path_buf
        );
        if (n >= 5 && target_pc >= (uintptr_t)start_addr && target_pc < (uintptr_t)end_addr) {
            matched_start = (uintptr_t)start_addr;
            matched_file_off = (uintptr_t)file_off;
            matched_inode = inode;
            if (n >= 6 && path_buf[0] != '\0') {
                snprintf(matched_path, sizeof(matched_path), "%s", path_buf);
            }
            found = 1;
            break;
        }
    }

    if (!found) {
        fclose(fp);
        return -1;
    }

    /*
     * Pass 2: locate the lowest VMA belonging to the same library mapping.
     * For Android extractNativeLibs="false" (zip-aligned .so inside base.apk),
     * file_off is an offset into the APK zip; subtracting the lowest ELF header
     * mapping's start_addr preserves the real in-SO offset instead of underflowing.
     */
    rewind(fp);
    uintptr_t lowest_base = matched_start;
    uintptr_t lowest_file_off = matched_file_off;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long start_addr = 0;
        unsigned long end_addr = 0;
        unsigned long file_off = 0;
        unsigned long inode = 0;
        char perms[8] = {0};
        char path_buf[256] = {0};

        int n = sscanf(
            line,
            "%lx-%lx %7s %lx %*s %lu %255[^\n]",
            &start_addr,
            &end_addr,
            perms,
            &file_off,
            &inode,
            path_buf
        );
        if (n >= 5 && matched_inode != 0 && inode == matched_inode &&
            (matched_path[0] == '\0' || strcmp(path_buf, matched_path) == 0)) {
            if ((uintptr_t)start_addr <= matched_start &&
                (uintptr_t)file_off <= matched_file_off) {
                /* Check if this mapping starts with the ELF magic header or is closer to the SO base */
                if ((uintptr_t)start_addr < lowest_base &&
                    (matched_start - (uintptr_t)start_addr) < 0x10000000UL) {
                    lowest_base = (uintptr_t)start_addr;
                    lowest_file_off = (uintptr_t)file_off;
                }
            }
        }
    }
    fclose(fp);

    /* If lowest_file_off == 0 (standalone .so), base = start - file_off; else relative to lowest VMA */
    uintptr_t computed_base =
        (lowest_file_off == 0) ? (matched_start - matched_file_off) : lowest_base;
    out_info->base_addr = computed_base;
    out_info->fn_offset = target_pc >= computed_base ? (target_pc - computed_base) : target_pc;
    if (matched_path[0] != '\0') {
        snprintf(out_info->so_path, sizeof(out_info->so_path), "%s", matched_path);
        snprintf(
            out_info->so_name,
            sizeof(out_info->so_name),
            "%s",
            extract_basename(matched_path)
        );
    }
    return 0;
}

int jnisleuth_resolve_module_offset(const void *fn_ptr, JNISleuthModuleOffset *out_info) {
    if (!out_info) {
        return -1;
    }
    memset(out_info, 0, sizeof(*out_info));
    snprintf(out_info->so_name, sizeof(out_info->so_name), "libunknown.so");
    snprintf(out_info->so_path, sizeof(out_info->so_path), "libunknown.so");

    uintptr_t raw_addr = (uintptr_t)fn_ptr;
#if defined(__arm__)
    raw_addr &= ~(uintptr_t)1;
#endif

    Dl_info dli;
    memset(&dli, 0, sizeof(dli));
    int has_dladdr = (dladdr((const void *)raw_addr, &dli) != 0 && dli.dli_fbase != NULL);

#if defined(__linux__) || defined(__ANDROID__)
    /* 1. Preferred on Linux/Android: dl_iterate_phdr handles PIE load bias and extractNativeLibs="false" */
    PhdrSearchCtx phdr_ctx;
    phdr_ctx.target_pc = raw_addr;
    phdr_ctx.out_info = out_info;
    phdr_ctx.found = 0;
    dl_iterate_phdr(phdr_match_cb, &phdr_ctx);

    if (phdr_ctx.found) {
        if (has_dladdr) {
            if (out_info->so_path[0] == '\0' || strcmp(out_info->so_name, "libunknown.so") == 0) {
                if (dli.dli_fname) {
                    snprintf(out_info->so_path, sizeof(out_info->so_path), "%s", dli.dli_fname);
                    snprintf(
                        out_info->so_name,
                        sizeof(out_info->so_name),
                        "%s",
                        extract_basename(dli.dli_fname)
                    );
                }
            }
            if (dli.dli_sname) {
                snprintf(out_info->symbol_name, sizeof(out_info->symbol_name), "%s", dli.dli_sname);
            }
        }
        return 0;
    }
#endif /* defined(__linux__) || defined(__ANDROID__) */

    if (has_dladdr) {
        uintptr_t base = (uintptr_t)dli.dli_fbase;
        out_info->base_addr = base;
        out_info->fn_offset = raw_addr >= base ? (raw_addr - base) : raw_addr;
        if (dli.dli_fname) {
            snprintf(out_info->so_path, sizeof(out_info->so_path), "%s", dli.dli_fname);
            snprintf(
                out_info->so_name,
                sizeof(out_info->so_name),
                "%s",
                extract_basename(dli.dli_fname)
            );
        }
        if (dli.dli_sname) {
            snprintf(out_info->symbol_name, sizeof(out_info->symbol_name), "%s", dli.dli_sname);
        }
        return 0;
    }

    /* 2. Fallback to /proc/self/maps when packer strips or unlinks dynamic phdrs */
    if (resolve_via_proc_maps(raw_addr, out_info) == 0) {
        return 0;
    }

    out_info->base_addr = 0;
    out_info->fn_offset = raw_addr;
    return -1;
}
