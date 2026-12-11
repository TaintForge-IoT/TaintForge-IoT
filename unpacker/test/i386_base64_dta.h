/* Private to qemu_unpacker.c. The profile covers up to two unpadded quartets in
 * the pinned static BusyBox decoder. The ordinary register and memory
 * transfers still carry the projected labels from ECX to stdout. */
enum {
    BASE64_QUARTET_BYTES = 4,
    BASE64_DECODED_BYTES = 3,
    BASE64_MAX_QUARTETS = 2,
    BASE64_INPUT_BYTES = BASE64_MAX_QUARTETS * BASE64_QUARTET_BYTES,
    BASE64_OUTPUT_BYTES = BASE64_MAX_QUARTETS * BASE64_DECODED_BYTES,
    BASE64_SEXTET_BITS = 6,
    BASE64_ACC_BITS = 32,
    BASE64_RESET_PC = 0x81d451b,
    BASE64_LOAD_PC = 0x81d451d,
    BASE64_SHIFT_PC = 0x81d457a,
    BASE64_OR_PC = 0x81d457d,
    BASE64_AFTER_OR_PC = 0x81d457f,
    BASE64_HIGH_STORE_PC = 0x81d458a,
    BASE64_PAIR_STORE_PC = 0x81d4590,
};

typedef enum {
    BASE64_INPUT, BASE64_RESET, BASE64_AFTER_RESET, BASE64_LOAD, BASE64_SHIFT, BASE64_OR, BASE64_AFTER_OR,
    BASE64_HIGH_STORE, BASE64_PAIR_STORE, BASE64_END_LOAD, BASE64_WRITE, BASE64_DONE,
} I386Base64Step;

static const char i386_base64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static struct {
    FILE *report;
    pid_t owner;
    const char *error;
    const char *image_sha256;
    ProvResourceId input;
    I386Base64Step step;
    uint8_t encoded[BASE64_INPUT_BYTES];
    uint8_t decoded[BASE64_OUTPUT_BYTES];
    ProvRootSetId input_roots[BASE64_INPUT_BYTES];
    ProvRootSetId output_roots[BASE64_OUTPUT_BYTES];
    ProvLabelId bit_sources[BASE64_ACC_BITS]; /* least significant bit first */
    ProvLabelId sextet_source;
    unsigned received, merged, stored;
    uint32_t staged, accumulator, sextet, reset_before;
    uint32_t syscall_address, syscall_capacity;
    int64_t syscall;
    bool exited_zero;
} i386_base64;

static bool i386_base64_options(const qemu_info_t *info, int argc, char **argv) {
    const char prefix[] = "dta-i386-base64-report=";
    const char *report_path = NULL;
    for (int i = 0; i < argc; ++i) {
        if (!g_str_has_prefix(argv[i], prefix))
            continue;
        if (report_path)
            return false;
        report_path = argv[i] + sizeof(prefix) - 1;
    }
    if (!report_path)
        return true;
    if (!*report_path || strcmp(info->target_name, "i386") || info->system_emulation ||
        trace_archive_enabled() || g_concolic || g_phase1.enabled || g_retire.state != TF_RETIRE_OFF)
        return false;
    i386_base64.report = fopen(report_path, "wx");
    i386_base64.owner = getpid();
    return i386_base64.report != NULL;
}

static const char *i386_base64_image_sha256(void) {
    static const struct {
        off_t size;
        const char *sha256;
    } images[] = {
        {2114856, "8b6e860e9706021344579bbe316b7fa0531eb0112f36a89e69c0eb0222a1728a"},
        {2142208, "8597364e774a6a7fe621a36cde205092e922ad16dacb00101bea9fbf0bfa0328"},
        {2142208, "04bfaa60eebe41eb1ea3c4a948c220385c78e0c91769144b1fe54b4df996bbf6"},
    };
    if (!main_image_path_init())
        return NULL;
    int fd = open(g_main_image_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat before, after;
    bool known_size = false;
    if (!fstat(fd, &before) && S_ISREG(before.st_mode)) {
        for (size_t i = 0; i < G_N_ELEMENTS(images); ++i) {
            if (before.st_size == images[i].size) {
                known_size = true;
                break;
            }
        }
    }
    const char *result = NULL;
    if (known_size) {
        GChecksum *sha = g_checksum_new(G_CHECKSUM_SHA256);
        uint8_t bytes[8192];
        off_t remaining = before.st_size;
        while (remaining > 0) {
            ssize_t count = read(fd, bytes, MIN((size_t)remaining, sizeof(bytes)));
            if (count < 0 && errno == EINTR)
                continue;
            if (count <= 0)
                break;
            g_checksum_update(sha, bytes, count);
            remaining -= count;
        }
        if (!remaining && !fstat(fd, &after) && proc_executable_same(&before, &after)) {
            const char *digest = g_checksum_get_string(sha);
            for (size_t i = 0; i < G_N_ELEMENTS(images); ++i) {
                if (before.st_size == images[i].size && !strcmp(digest, images[i].sha256)) {
                    result = images[i].sha256;
                    break;
                }
            }
        }
        g_checksum_free(sha);
    }
    close(fd);
    return result;
}

static bool i386_base64_active(unsigned vcpu) {
    if (!i386_base64.report || vcpu != 0 || getpid() != i386_base64.owner || i386_base64.error)
        return false;
    if (__atomic_load_n(&g_ir_vcpus, __ATOMIC_ACQUIRE) == 1)
        return true;
    i386_base64.error = "multiple_vcpus";
    return false;
}

static void i386_base64_bind_stdin(unsigned vcpu) {
    if (!i386_base64_active(vcpu))
        return;
    i386_base64.image_sha256 = i386_base64_image_sha256();
    if (!i386_base64.image_sha256) {
        i386_base64.error = "unrecognized_image";
        return;
    }
    struct stat input;
    if (fstat(STDIN_FILENO, &input) || !S_ISFIFO(input.st_mode)) {
        i386_base64.error = "stdin_requires_pipe";
        return;
    }
    ProvResourceKey key = {.kind = PROV_RESOURCE_STREAM, .scope_id = g_analysis_scope_id,
                           .object_id = g_next_resource_object_id++};
    i386_base64.input = prov_resource_intern(g_prov_registry, &key, "stdin",
                                             PROV_RESOURCE_ROLE_FUZZ_INPUT);
    if (i386_base64.input == PROV_RESOURCE_ID_INVALID ||
        !prov_fd_table_bind_new(g_prov_fd_table, STDIN_FILENO, i386_base64.input, 0, 0, NULL))
        i386_base64.error = "stdin_binding_failed";
}

static bool i386_base64_capture(const char *event, uint32_t pc, uint64_t address, uint32_t size,
                                 uint8_t bytes[BASE64_INPUT_BYTES],
                                 ProvLabelView labels[BASE64_INPUT_BYTES]) {
    if (size > BASE64_INPUT_BYTES || address > UINT32_MAX ||
        address + size > (UINT64_C(1) << 32) ||
        (size && !guest_read_bytes(address, bytes, size)))
        return false;
    for (uint32_t i = 0; i < size; ++i) {
        ProvLabelId id = shadow_load_label(g_shadow, address + i);
        if (!prov_label_get(g_prov_registry, id, &labels[i]))
            return false;
    }
    FILE *report = i386_base64.report;
    fprintf(report, "{\"event\":\"%s\",\"pc\":%u,\"address\":%" PRIu64 ",\"bytes\":[",
            event, pc, address);
    for (uint32_t i = 0; i < size; ++i) {
        ProvRootSetView set;
        bool valid = prov_root_set_get(g_prov_registry, labels[i].data_roots, &set);
        unsigned matched = 0, other = 0;
        fprintf(report, "%s{\"value\":%u,\"data_complete\":%s,\"stdin_offsets\":[",
                i ? "," : "", bytes[i], labels[i].complete_mask & PROV_COMPLETE_DATA ? "true" : "false");
        for (uint32_t j = 0; valid && j < set.count; ++j) {
            ProvRootKey key;
            if (prov_root_get(g_prov_registry, set.roots[j], &key) &&
                key.kind == PROV_ROOT_RESOURCE_BYTE && key.source_id == i386_base64.input)
                fprintf(report, "%s%" PRIu64, matched++ ? "," : "", key.offset);
            else
                ++other;
        }
        fprintf(report, "],\"other_roots\":%u}", other);
    }
    fputs("]}\n", report);
    return true;
}

static bool i386_base64_same_data(const ProvLabelView *label, ProvRootSetId roots) {
    return (label->complete_mask & PROV_COMPLETE_DATA) && label->data_roots == roots;
}

static void i386_base64_syscall_enter(unsigned vcpu, int64_t num, uint64_t fd,
                                      uint64_t address, uint64_t count) {
    if (!i386_base64_active(vcpu))
        return;
    if (process_transition_i386(num)) {
        i386_base64.error = "process_transition";
        return;
    }
    if (num == 1 || num == 252) {
        i386_base64.exited_zero = fd == 0;
        return;
    }
    if ((num != 3 || fd != STDIN_FILENO) && (num != 4 || fd != STDOUT_FILENO))
        return;
    if (i386_base64.syscall || address > UINT32_MAX || count > UINT32_MAX) {
        i386_base64.error = "invalid_stdio_call";
        return;
    }
    i386_base64.syscall = num;
    i386_base64.syscall_address = address;
    i386_base64.syscall_capacity = count;
}

static void i386_base64_syscall_return(unsigned vcpu, int64_t num, int64_t count) {
    if (!i386_base64_active(vcpu) || !i386_base64.syscall)
        return;
    if (i386_base64.syscall != num || count < 0 || count > i386_base64.syscall_capacity) {
        i386_base64.error = "invalid_stdio_return";
        return;
    }
    i386_base64.syscall = 0;
    uint8_t bytes[BASE64_INPUT_BYTES];
    ProvLabelView labels[BASE64_INPUT_BYTES];
    if (num == 3) {
        if (i386_base64.step != BASE64_INPUT ||
            count > BASE64_INPUT_BYTES - i386_base64.received ||
            (!count && (!i386_base64.received || i386_base64.received % BASE64_QUARTET_BYTES))) {
            i386_base64.error = "requires_one_or_two_complete_quartets";
            return;
        }
        if (!i386_base64_capture("read", 0, i386_base64.syscall_address, count, bytes, labels)) {
            i386_base64.error = "missing_read_shadow";
            return;
        }
        for (uint32_t i = 0; i < (uint32_t)count; ++i) {
            unsigned offset = i386_base64.received;
            ProvRootSetView set;
            ProvRootKey key;
            if (!memchr(i386_base64_alphabet, bytes[i], sizeof(i386_base64_alphabet) - 1)) {
                i386_base64.error = "requires_unpadded_alphabet";
                return;
            }
            if (!(labels[i].complete_mask & PROV_COMPLETE_DATA) ||
                !prov_root_set_get(g_prov_registry, labels[i].data_roots, &set) || set.count != 1 ||
                !prov_root_get(g_prov_registry, set.roots[0], &key) || key.kind != PROV_ROOT_RESOURCE_BYTE ||
                key.source_id != i386_base64.input || key.offset != offset) {
                i386_base64.error = "stdin_offset_mismatch";
                return;
            }
            i386_base64.encoded[offset] = bytes[i];
            i386_base64.input_roots[offset] = labels[i].data_roots;
            ++i386_base64.received;
        }
        if (!count)
            i386_base64.step = BASE64_RESET;
        return;
    }
    unsigned expected = i386_base64.received / BASE64_QUARTET_BYTES * BASE64_DECODED_BYTES;
    if (i386_base64.step != BASE64_WRITE || count != expected || i386_base64.stored != expected ||
        !i386_base64_capture("write", 0, i386_base64.syscall_address, count, bytes, labels)) {
        i386_base64.error = "missing_stdout_shadow";
        return;
    }
    for (unsigned i = 0; i < expected; ++i) {
        if (bytes[i] != i386_base64.decoded[i] ||
            !i386_base64_same_data(&labels[i], i386_base64.output_roots[i])) {
            i386_base64.error = "stdout_shadow_mismatch";
            return;
        }
    }
    i386_base64.step = BASE64_DONE;
}

static bool i386_base64_opcode(const InsnExecCtx *insn, const char *bytes, size_t size) {
    return insn->size == size && memcmp(insn->instr_bytes, bytes, size) == 0;
}

static void i386_base64_load(unsigned vcpu, const InsnExecCtx *insn, uint64_t address, uint32_t size) {
    if (!i386_base64_active(vcpu))
        return;
    uint8_t bytes[BASE64_INPUT_BYTES];
    ProvLabelView labels[BASE64_INPUT_BYTES];
    unsigned index = i386_base64.merged;
    if (!i386_base64_opcode(insn, "\x0f\xb6\x13", 3) || size != 1 ||
        (i386_base64.step != BASE64_LOAD && i386_base64.step != BASE64_END_LOAD) ||
        (index && address != (uint64_t)i386_base64.staged + index) ||
        !i386_base64_capture("decoder_load", insn->pc, address, size, bytes, labels)) {
        i386_base64.error = "unexpected_decoder_load";
        return;
    }
    if (i386_base64.step == BASE64_END_LOAD) {
        if (bytes[0] || !i386_base64_same_data(&labels[0], PROV_ROOT_SET_EMPTY))
            i386_base64.error = "invalid_terminator";
        else
            i386_base64.step = BASE64_WRITE;
        return;
    }
    if (index >= i386_base64.received || bytes[0] != i386_base64.encoded[index] ||
        !i386_base64_same_data(&labels[0], i386_base64.input_roots[index])) {
        i386_base64.error = "decoder_load_label_mismatch";
        return;
    }
    if (!index)
        i386_base64.staged = address;
    /* A sextet has six data bits from the classified symbol. This includes
     * the two paths that select constants for '+' and '/'. */
    const char *symbol = memchr(i386_base64_alphabet, bytes[0], sizeof(i386_base64_alphabet) - 1);
    if (!symbol) {
        i386_base64.error = "requires_unpadded_alphabet";
        return;
    }
    i386_base64.sextet = symbol - i386_base64_alphabet;
    i386_base64.sextet_source = prov_label_intern(g_prov_registry, &labels[0]);
    i386_base64.step = BASE64_SHIFT;
}

static ProvLabelId i386_base64_merge_data(ProvLabelId old, ProvLabelId projected) {
    ProvLabelView native, exact;
    if (!prov_label_get(g_prov_registry, old, &native) ||
        !prov_label_get(g_prov_registry, projected, &exact) ||
        !(exact.complete_mask & PROV_COMPLETE_DATA))
        return PROV_LABEL_ID_INVALID;
    native.data_roots = exact.data_roots;
    native.complete_mask |= PROV_COMPLETE_DATA;
    return prov_label_intern(g_prov_registry, &native);
}

static bool i386_base64_project(RegShadow *regs, uint32_t reg, const ProvLabelId bits[BASE64_ACC_BITS],
                                uint64_t pc) {
    RegSlice slice = reg_slice_from_x86(reg, 4);
    ProvLabelId labels[4];
    if (!reg_slice_load_labels(regs, slice, labels))
        return false;
    for (unsigned byte = 0; byte < G_N_ELEMENTS(labels); ++byte) {
        ProvLabelId projection = prov_label_join_many(g_prov_registry, bits + 8U * byte, 8);
        labels[byte] = i386_base64_merge_data(labels[byte], projection);
        if (labels[byte] == PROV_LABEL_ID_INVALID)
            return false;
    }
    return reg_slice_store_labels(regs, slice, labels, G_N_ELEMENTS(labels), pc);
}

static void i386_base64_instruction(unsigned vcpu, const InsnExecCtx *insn, RegShadow *regs,
                                    const uint64_t values[REG_COUNT], uint32_t valid) {
    uint64_t pc = insn->pc;
    if ((pc != BASE64_RESET_PC && pc != BASE64_LOAD_PC && pc != BASE64_SHIFT_PC &&
         pc != BASE64_OR_PC && pc != BASE64_AFTER_OR_PC) || !i386_base64_active(vcpu))
        return;
    const uint32_t ecx = 1U << DTA_REG_RCX;
    if (pc == BASE64_RESET_PC) {
        if (i386_base64.step != BASE64_RESET || !(valid & ecx) ||
            !i386_base64_opcode(insn, "\x31\xc9", 2) ||
            (i386_base64.merged && values[DTA_REG_RCX] != i386_base64.accumulator)) {
            i386_base64.error = "unexpected_accumulator_reset";
            return;
        }
        i386_base64.reset_before = values[DTA_REG_RCX];
        i386_base64.step = BASE64_AFTER_RESET;
        return;
    }
    if (pc == BASE64_LOAD_PC) {
        if (i386_base64.step != BASE64_AFTER_RESET)
            return;
        if (!(valid & ecx) || values[DTA_REG_RCX] != 0) {
            i386_base64.error = "accumulator_not_zero_after_reset";
            return;
        }
        ProvLabelId native[4], clean[4] = {0};
        if (!reg_slice_load_labels(regs, reg_slice_from_x86(X86_REG_ECX, 4), native) ||
            memcmp(native, clean, sizeof(native))) {
            i386_base64.error = "accumulator_shadow_not_clean_after_reset";
            return;
        }
        memset(i386_base64.bit_sources, 0, sizeof(i386_base64.bit_sources));
        i386_base64.accumulator = 0;
        fprintf(i386_base64.report,
                "{\"event\":\"accumulator_reset\",\"pc\":%u,\"input_offset\":%u,\"before\":%u,\"after\":0}\n",
                BASE64_RESET_PC, i386_base64.merged, i386_base64.reset_before);
        i386_base64.step = i386_base64.merged == i386_base64.received ? BASE64_END_LOAD : BASE64_LOAD;
        return;
    }
    uint32_t needed = (1U << DTA_REG_RCX) | (1U << DTA_REG_RDX) |
                      (1U << DTA_REG_RBX) | (1U << DTA_REG_RBP);
    if ((valid & needed) != needed || i386_base64.step < BASE64_SHIFT ||
        i386_base64.step > BASE64_AFTER_OR) {
        i386_base64.error = "missing_accumulator_boundary";
        return;
    }
    ProvLabelId *bits = i386_base64.bit_sources;
    uint32_t shifted = i386_base64.accumulator << BASE64_SEXTET_BITS;
    if (pc == BASE64_SHIFT_PC && i386_base64.step == BASE64_SHIFT &&
        i386_base64_opcode(insn, "\xc1\xe1\x06", 3) &&
        values[DTA_REG_RCX] == i386_base64.accumulator &&
        values[DTA_REG_RDX] == i386_base64.encoded[i386_base64.merged] &&
        values[DTA_REG_RBX] == (uint64_t)i386_base64.staged + i386_base64.merged + 1 &&
        values[DTA_REG_RBP] == i386_base64.sextet) {
        ProvLabelId sextet_bits[BASE64_ACC_BITS] = {0};
        for (unsigned i = 0; i < BASE64_SEXTET_BITS; ++i)
            sextet_bits[i] = i386_base64.sextet_source;
        if (i386_base64_project(regs, X86_REG_EBP, sextet_bits, insn->pc)) {
            i386_base64.step = BASE64_OR;
            return;
        }
    } else if (pc == BASE64_OR_PC && i386_base64.step == BASE64_OR &&
               i386_base64_opcode(insn, "\x09\xe9", 2) &&
               values[DTA_REG_RCX] == shifted && values[DTA_REG_RBP] == i386_base64.sextet) {
        memmove(bits + BASE64_SEXTET_BITS, bits, (BASE64_ACC_BITS - BASE64_SEXTET_BITS) * sizeof(*bits));
        memset(bits, 0, BASE64_SEXTET_BITS * sizeof(*bits));
        if (i386_base64_project(regs, X86_REG_ECX, bits, insn->pc)) {
            i386_base64.step = BASE64_AFTER_OR;
            return;
        }
    } else if (pc == BASE64_AFTER_OR_PC && i386_base64.step == BASE64_AFTER_OR &&
               i386_base64_opcode(insn, "\x46", 1) &&
               values[DTA_REG_RCX] == (shifted | i386_base64.sextet)) {
        for (unsigned i = 0; i < BASE64_SEXTET_BITS; ++i)
            bits[i] = i386_base64.sextet_source;
        if (i386_base64_project(regs, X86_REG_ECX, bits, insn->pc)) {
            i386_base64.accumulator = shifted | i386_base64.sextet;
            ++i386_base64.merged;
            i386_base64.step = i386_base64.merged % BASE64_QUARTET_BYTES ? BASE64_LOAD : BASE64_HIGH_STORE;
            return;
        }
    }
    i386_base64.error = "accumulator_mismatch";
}

static void i386_base64_store(unsigned vcpu, const InsnExecCtx *insn, uint64_t address, uint32_t size) {
    if (!i386_base64_active(vcpu))
        return;
    bool first = insn->pc == BASE64_HIGH_STORE_PC;
    unsigned offset = i386_base64.stored;
    unsigned quartet_byte = first ? 0 : 1;
    uint8_t bytes[BASE64_INPUT_BYTES];
    ProvLabelView labels[BASE64_INPUT_BYTES];
    if (i386_base64.step != (first ? BASE64_HIGH_STORE : BASE64_PAIR_STORE) ||
        address != (uint64_t)i386_base64.staged + offset || size != (first ? 1U : 2U) ||
        offset + size > BASE64_OUTPUT_BYTES ||
        !(first ? i386_base64_opcode(insn, "\x88\x10", 2) :
                  i386_base64_opcode(insn, "\x66\x89\x50\x01", 4)) ||
        !i386_base64_capture("decoder_store", insn->pc, address, size, bytes, labels)) {
        i386_base64.error = "unexpected_decoder_store";
        return;
    }
    for (unsigned i = 0; i < size; ++i) {
        unsigned shift = 8U * (BASE64_DECODED_BYTES - 1 - quartet_byte - i);
        ProvLabelId projected = prov_label_join_many(g_prov_registry, i386_base64.bit_sources + shift, 8);
        ProvLabelView exact;
        if (!prov_label_get(g_prov_registry, projected, &exact) ||
            !(exact.complete_mask & PROV_COMPLETE_DATA) ||
            bytes[i] != (uint8_t)(i386_base64.accumulator >> shift) ||
            !i386_base64_same_data(&labels[i], exact.data_roots)) {
            i386_base64.error = "decoder_store_label_mismatch";
            return;
        }
        i386_base64.decoded[offset + i] = bytes[i];
        i386_base64.output_roots[offset + i] = labels[i].data_roots;
    }
    i386_base64.stored += size;
    i386_base64.step = first ? BASE64_PAIR_STORE : BASE64_RESET;
}

static void i386_base64_finish(void) {
    if (!i386_base64.report || getpid() != i386_base64.owner)
        return;
    const char *reason = i386_base64.error;
    if (!reason && __atomic_load_n(&g_ir_vcpus, __ATOMIC_ACQUIRE) != 1)
        reason = "requires_single_vcpu";
    if (!reason && (i386_base64.step != BASE64_DONE || i386_base64.syscall || !i386_base64.exited_zero))
        reason = "incomplete_run";
    fprintf(i386_base64.report,
            "{\"event\":\"finish\",\"schema\":1,\"status\":\"%s\",\"reason\":\"%s\",\"image_sha256\":\"%s\"}\n",
            reason ? "unsupported" : "observed", reason ? reason : "stdout_verified",
            i386_base64.image_sha256 ? i386_base64.image_sha256 : "");
    if (fclose(i386_base64.report))
        fputs("[I386-BASE64-DTA] report write failed\n", stderr);
    i386_base64.report = NULL;
}
