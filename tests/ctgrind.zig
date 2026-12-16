//! The constant-time check, by the ctgrind method: under valgrind's
//! memcheck, `std.crypto.timing_safe.classify` marks a secret's bytes
//! undefined, memcheck reports each branch and each address computed from
//! them, and `declassify` marks an output defined once it is meant to be
//! public. `zig build ctgrind` builds this program as a release is built,
//! for the baseline processor and for x86-64-v3 with AES-NI, and runs each
//! under valgrind, which fails on any report.
//!
//! It checks the kernel's builds directly, the target's, x86-64-v2 with
//! AES-NI and x86-64-v3, whichever the processor would choose, and the
//! library's API above them: Ed25519 key generation and
//! signing, X25519 key generation and shared secrets, base64 of a secret
//! both ways, HMAC-SHA-256 and HKDF, AES-256-CBC of a message long enough
//! for the wide decryption of every build and of a wrong padding, the
//! cipher's MAC check of a right MAC and of a wrong one, the Megolm ratchet
//! and a group message's decryption, whose MAC check passes and fails, the
//! short authentication string from key pair to MACs and their checks of
//! right and wrong MACs, and PK encryption, decryption, pickling and
//! signing. Of what vodozemac adds, it checks the whole MAC of version 2
//! and its check, the ordering and merging of group session copies, a
//! dehydrated device sealed under a marked key from an account of marked
//! keys, ECIES's and HPKE's channels opened from marked keys, and their
//! messages, and a byte array in vodozemac's JSON pickles, written from
//! marked bytes and read back from its marked digits. Each case computes
//! its result from inputs that are not marked, then again from marked
//! ones, and compares the two.
//!
//! What ChaCha20-Poly1305 decrypts is not checked: std's `decrypt`
//! (`std/crypto/chacha20.zig`) branches on whether the tag matched without
//! declassifying it, which memcheck reports, though the caller learns it
//! anyway. Of a JSON pickle, only its byte arrays are checked: the format
//! writes each secret byte as decimal digits, whose count shows in the
//! output, and the rest of the JSON is the pickle's shape, which std's
//! scanner reads (`src/pickle/json.zig`).
//!
//! valgrind cannot run the SHA extensions, so the kernel's build for them
//! is not checked here, and the program says so; it is the build for
//! x86-64-v3 with std's SHA-256 in the processor's instructions. On a
//! processor with them, the dispatch's agreement test
//! (`src/crypto/dispatch.zig`) and the review's vectors
//! (`.audit/probes/crypto-review/symmetric/`) check that it gives the
//! results the other builds give. A build without AES-NI computes AES in
//! software, bitsliced, and sets its key up without a table
//! (`src/crypto/kernel/aes_soft.zig`), so AES is checked on every build.

const std = @import("std");
const builtin = @import("builtin");
const olm = @import("olm");
const portable = @import("kernel");
const x86_64_v2_aes = if (builtin.cpu.arch == .x86_64) @import("kernel_x86_64_v2_aes") else portable;
const x86_64_v3 = if (builtin.cpu.arch == .x86_64) @import("kernel_x86_64_v3") else portable;
const classify = std.crypto.timing_safe.classify;
const declassify = std.crypto.timing_safe.declassify;

pub fn main(init: std.process.Init) !void {
    if (std.valgrind.runningOnValgrind() == 0) std.process.fatal("run this under valgrind, as `zig build ctgrind` does", .{});

    var stdout_buffer: [1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(init.io, &stdout_buffer);
    const out = &stdout_writer.interface;

    try checkKernel(portable, "the target's kernel", out);
    if (x86_64_v2_aes != portable) {
        // valgrind's processor runs x86-64-v2 with AES-NI and PCLMUL when
        // the library chose a build at least that high, or the target has
        // them already.
        const target_has_v2_aes = std.Target.x86.featureSetHasAll(builtin.cpu.features, .{ .aes, .pclmul, .sse4_2, .popcnt });
        if (target_has_v2_aes or !std.mem.eql(u8, olm.kernelBuildName(), "the target's")) {
            try checkKernel(x86_64_v2_aes, "the x86-64-v2 kernel with AES-NI", out);
        } else {
            try out.print("skipped the x86-64-v2 kernel with AES-NI: valgrind's processor lacks a feature it needs\n", .{});
        }
    }
    if (x86_64_v3 != portable) {
        // valgrind's processor runs x86-64-v3 with AES-NI when the library
        // chose a build at least that high, or the target has it already.
        const target_has_v3 = std.Target.x86.featureSetHasAll(builtin.cpu.features, .{ .aes, .avx2, .bmi2, .fma, .movbe });
        if (target_has_v3 or !std.mem.eql(u8, olm.kernelBuildName(), "the target's")) {
            try checkKernel(x86_64_v3, "the x86-64-v3 kernel", out);
        } else {
            try out.print("skipped the x86-64-v3 kernel: valgrind's processor lacks a feature it needs\n", .{});
        }
    }
    if (builtin.cpu.arch == .x86_64) {
        try out.print("not checked: the x86-64-v3 kernel with the SHA extensions, which valgrind cannot run\n", .{});
    }
    try checkLibrary(out);
    try checkSasAndPk(out);
    try checkVodozemacParts(out);
    try out.flush();
}

fn expect(ok: bool, comptime what: []const u8) void {
    if (!ok) std.process.fatal("{s} gave a different result from marked inputs", .{what});
}

fn checkKernel(comptime Kernel: type, comptime name: []const u8, out: *std.Io.Writer) !void {
    var prng: std.Random.DefaultPrng = .init(0xc7);
    const random = prng.random();
    const msg = "a message to sign";
    for (0..4) |_| {
        // Ed25519: a public key and a signature from an expanded secret.
        var expanded: [64]u8 = undefined;
        random.bytes(&expanded);
        std.crypto.ecc.Edwards25519.scalar.clamp(expanded[0..32]);
        const public_key = Kernel.ed25519.publicKey(expanded[0..32]);
        const signature = Kernel.ed25519.sign(&expanded, public_key, msg);
        var marked_expanded = expanded;
        classify(&marked_expanded);
        var marked_public_key = Kernel.ed25519.publicKey(marked_expanded[0..32]);
        declassify(&marked_public_key);
        expect(std.mem.eql(u8, &public_key, &marked_public_key), "ed25519.publicKey");
        var marked_signature = Kernel.ed25519.sign(&marked_expanded, public_key, msg);
        declassify(&marked_signature);
        expect(std.mem.eql(u8, &signature, &marked_signature), "ed25519.sign");

        // X25519: a public key and a shared secret, and a point of small
        // order, whose error is public.
        var secret: [32]u8 = undefined;
        random.bytes(&secret);
        var peer_secret: [32]u8 = undefined;
        random.bytes(&peer_secret);
        const peer = Kernel.x25519.recoverPublicKey(peer_secret);
        const shared = try Kernel.x25519.scalarmult(secret, peer);
        var marked_secret = secret;
        classify(&marked_secret);
        var marked_x_public = Kernel.x25519.recoverPublicKey(marked_secret);
        declassify(&marked_x_public);
        expect(std.mem.eql(u8, &Kernel.x25519.recoverPublicKey(secret), &marked_x_public), "x25519.recoverPublicKey");
        var marked_shared = try Kernel.x25519.scalarmult(marked_secret, peer);
        declassify(&marked_shared);
        expect(std.mem.eql(u8, &shared, &marked_shared), "x25519.scalarmult");
        const small_order: [32]u8 = @splat(0);
        expect(Kernel.x25519.scalarmult(marked_secret, small_order) == error.IdentityElement, "x25519.scalarmult of a small order");

        // base64 of a secret, and back, strict and lax.
        var encoded: [Kernel.base64.encodedLength(expanded.len)]u8 = undefined;
        Kernel.base64.encode(&encoded, &expanded);
        var marked_encoded: [encoded.len]u8 = undefined;
        Kernel.base64.encode(&marked_encoded, &marked_expanded);
        var decoded: [expanded.len]u8 = undefined;
        try Kernel.base64.decode(&decoded, &marked_encoded);
        declassify(&decoded);
        expect(std.mem.eql(u8, &expanded, &decoded), "base64.decode");
        Kernel.base64.decodeLax(&decoded, &marked_encoded);
        declassify(&decoded);
        expect(std.mem.eql(u8, &expanded, &decoded), "base64.decodeLax");
        declassify(&marked_encoded);
        expect(std.mem.eql(u8, &encoded, &marked_encoded), "base64.encode");

        // HMAC-SHA-256 and HKDF under a secret key.
        var mac: [32]u8 = undefined;
        Kernel.hmac.HmacSha256.create(&mac, msg, &secret);
        var marked_mac: [32]u8 = undefined;
        Kernel.hmac.HmacSha256.create(&marked_mac, msg, &marked_secret);
        declassify(&marked_mac);
        expect(std.mem.eql(u8, &mac, &marked_mac), "hmac.HmacSha256.create");
        var okm: [80]u8 = undefined;
        Kernel.hmac.HkdfSha256.derive(okm.len, &okm, "", &secret, "OLM_KEYS");
        var marked_okm: [80]u8 = undefined;
        Kernel.hmac.HkdfSha256.derive(marked_okm.len, &marked_okm, "", &marked_secret, "OLM_KEYS");
        var revealed_okm = marked_okm;
        declassify(&revealed_okm);
        expect(std.mem.eql(u8, &okm, &revealed_okm), "hmac.HkdfSha256.derive");

        // AES-256-CBC under the derived key, of a secret plaintext.
        var ciphertext: [Kernel.aes_cbc.paddedLength(expanded.len)]u8 = undefined;
        Kernel.aes_cbc.aes256.encrypt(okm[0..32].*, &ciphertext, &expanded, okm[64..80].*);
        var marked_ciphertext: [ciphertext.len]u8 = undefined;
        Kernel.aes_cbc.aes256.encrypt(marked_okm[0..32].*, &marked_ciphertext, &marked_expanded, marked_okm[64..80].*);
        declassify(&marked_ciphertext);
        expect(std.mem.eql(u8, &ciphertext, &marked_ciphertext), "aes_cbc.aes256.encrypt");
        var plaintext: [ciphertext.len]u8 = undefined;
        var length = try Kernel.aes_cbc.aes256.decrypt(marked_okm[0..32].*, &plaintext, &ciphertext, marked_okm[64..80].*);
        declassify(&length);
        declassify(&plaintext);
        expect(std.mem.eql(u8, &expanded, plaintext[0..length]), "aes_cbc.aes256.decrypt");

        // A ciphertext whose padding is wrong: a flipped bit in the block
        // before the last makes the last byte 17.
        var spoiled = ciphertext;
        spoiled[spoiled.len - 17] ^= 0x01;
        expect(Kernel.aes_cbc.aes256.decrypt(marked_okm[0..32].*, &plaintext, &spoiled, marked_okm[64..80].*) == error.InvalidPadding, "aes_cbc.aes256.decrypt of a wrong padding");

        // A secret plaintext long enough that decryption runs the wide
        // path of every build: groups of 16 blocks in software and of 8
        // with AES-NI.
        var long: [300]u8 = undefined;
        random.bytes(&long);
        var marked_long = long;
        classify(&marked_long);
        var long_ciphertext: [Kernel.aes_cbc.paddedLength(long.len)]u8 = undefined;
        Kernel.aes_cbc.aes256.encrypt(okm[0..32].*, &long_ciphertext, &long, okm[64..80].*);
        var marked_long_ciphertext: [long_ciphertext.len]u8 = undefined;
        Kernel.aes_cbc.aes256.encrypt(marked_okm[0..32].*, &marked_long_ciphertext, &marked_long, marked_okm[64..80].*);
        declassify(&marked_long_ciphertext);
        expect(std.mem.eql(u8, &long_ciphertext, &marked_long_ciphertext), "aes_cbc.aes256.encrypt of 300 bytes");
        var long_plaintext: [long_ciphertext.len]u8 = undefined;
        length = try Kernel.aes_cbc.aes256.decrypt(marked_okm[0..32].*, &long_plaintext, &long_ciphertext, marked_okm[64..80].*);
        declassify(&length);
        declassify(&long_plaintext);
        expect(std.mem.eql(u8, &long, long_plaintext[0..length]), "aes_cbc.aes256.decrypt of 300 bytes");
    }
    try out.print("checked {s}: ed25519, x25519, base64, hmac, hkdf, and aes-256-cbc {s}, wide and narrow, with a wrong padding\n", .{
        name,
        if (Kernel.aes_cbc.aes256.has_hardware_support) "with the processor's AES" else "in software",
    });
}

fn checkLibrary(out: *std.Io.Writer) !void {
    const msg = "a message to sign";
    var seed: [32]u8 = @splat(0x5e);
    seed[0] = 0x01;

    // Ed25519 key generation from a seed, and a signature.
    const key_pair = olm.ed25519.KeyPair.generateDeterministic(seed);
    const signature = key_pair.sign(msg);
    var marked_seed = seed;
    classify(&marked_seed);
    var marked_pair = olm.ed25519.KeyPair.generateDeterministic(marked_seed);
    declassify(&marked_pair.public_key);
    expect(std.mem.eql(u8, &key_pair.public_key, &marked_pair.public_key), "ed25519.KeyPair.generateDeterministic");
    var marked_signature = marked_pair.sign(msg);
    declassify(&marked_signature);
    expect(std.mem.eql(u8, &signature, &marked_signature), "ed25519.KeyPair.sign");

    // X25519 key generation, and a shared secret.
    const peer = olm.x25519.generateDeterministic(@splat(0x77));
    const x_pair = olm.x25519.generateDeterministic(seed);
    var marked_x_pair = olm.x25519.generateDeterministic(marked_seed);
    declassify(&marked_x_pair.public_key);
    expect(std.mem.eql(u8, &x_pair.public_key, &marked_x_pair.public_key), "x25519.generateDeterministic");
    const shared = try olm.x25519.scalarmult(seed, peer.public_key);
    var marked_shared = try olm.x25519.scalarmult(marked_seed, peer.public_key);
    declassify(&marked_shared);
    expect(std.mem.eql(u8, &shared, &marked_shared), "x25519.scalarmult");

    // base64 of a secret key, as the C API and pickles carry it.
    var encoded: [olm.base64.encodedLength(seed.len)]u8 = undefined;
    _ = olm.base64.encode(&encoded, &seed);
    var marked_encoded: [encoded.len]u8 = undefined;
    _ = olm.base64.encode(&marked_encoded, &marked_seed);
    var decoded: [seed.len]u8 = undefined;
    _ = try olm.base64.decode(&decoded, &marked_encoded);
    declassify(&decoded);
    expect(std.mem.eql(u8, &seed, &decoded), "base64.decode");
    _ = try olm.base64.decodeLax(&decoded, &marked_encoded);
    declassify(&decoded);
    expect(std.mem.eql(u8, &seed, &decoded), "base64.decodeLax");
    declassify(&marked_encoded);
    expect(std.mem.eql(u8, &encoded, &marked_encoded), "base64.encode");

    // The cipher: HKDF, AES-256-CBC, HMAC-SHA-256 and the MAC check.
    const plaintext = "the plaintext of a message, longer than one block";
    var marked_plaintext = plaintext.*;
    classify(&marked_plaintext);
    var keys = olm.cipher.Keys.derive(&seed, olm.cipher.info.megolm);
    var marked_keys = olm.cipher.Keys.derive(&marked_seed, olm.cipher.info.megolm);
    var ciphertext: [olm.cipher.ciphertextLength(plaintext.len)]u8 = undefined;
    keys.encrypt(&ciphertext, plaintext);
    var marked_ciphertext: [ciphertext.len]u8 = undefined;
    marked_keys.encrypt(&marked_ciphertext, &marked_plaintext);
    declassify(&marked_ciphertext);
    expect(std.mem.eql(u8, &ciphertext, &marked_ciphertext), "cipher.Keys.encrypt");
    const mac = keys.authenticate(&ciphertext);
    var marked_mac = marked_keys.authenticate(&ciphertext);
    declassify(&marked_mac);
    expect(std.mem.eql(u8, &mac, &marked_mac), "cipher.Keys.authenticate");
    var is_authentic = marked_keys.isAuthentic(&ciphertext, &mac);
    declassify(&is_authentic);
    expect(is_authentic, "cipher.Keys.isAuthentic");
    var wrong_mac = mac;
    wrong_mac[mac.len - 1] ^= 0x80;
    is_authentic = marked_keys.isAuthentic(&ciphertext, &wrong_mac);
    declassify(&is_authentic);
    expect(!is_authentic, "cipher.Keys.isAuthentic of a wrong MAC");
    var decrypted: [ciphertext.len]u8 = undefined;
    var length = try marked_keys.decrypt(&decrypted, &ciphertext);
    declassify(&length);
    declassify(&decrypted);
    expect(std.mem.eql(u8, plaintext, decrypted[0..length]), "cipher.Keys.decrypt");
    keys.deinit();
    marked_keys.deinit();

    // The Megolm ratchet, whose counter is public and whose parts are not.
    var parts: [olm.megolm.Ratchet.length]u8 = undefined;
    for (&parts, 0..) |*b, i| b.* = @truncate(i *% 13);
    var ratchet: olm.megolm.Ratchet = .init(&parts, 0x00fe_fffe);
    ratchet.advanceTo(0x0100_0203);
    ratchet.advance();
    var marked_parts = parts;
    classify(&marked_parts);
    var marked_ratchet: olm.megolm.Ratchet = .init(&marked_parts, 0x00fe_fffe);
    marked_ratchet.advanceTo(0x0100_0203);
    marked_ratchet.advance();
    declassify(marked_ratchet.bytes());
    expect(std.mem.eql(u8, ratchet.bytes(), marked_ratchet.bytes()), "megolm.Ratchet.advanceTo");

    // A group message of 300 bytes, which AES decrypts in wide groups,
    // opened by a session whose ratchet is marked, and by one whose
    // ratchet is wrong under the right signing key, so that the signature
    // holds and the MAC check fails.
    var group: olm.megolm.OutboundSession = .generateDeterministic(@splat(0x21));
    defer group.deinit();
    var group_inbound = try olm.megolm.InboundSession.init(&group.sessionKey());
    var exported = try group_inbound.exportAt(0);
    group_inbound.deinit();
    const long_plaintext: [300]u8 = @splat('p');
    var group_buffer: [512]u8 = undefined;
    const group_message = try group.encrypt(&long_plaintext, &group_buffer);
    classify(exported[5..][0..olm.megolm.Ratchet.length]);
    var marked_inbound = try olm.megolm.InboundSession.import(&exported);
    defer marked_inbound.deinit();
    var group_out: [group_buffer.len]u8 = undefined;
    const opened = try marked_inbound.decrypt(group_message, &group_out);
    declassify(&group_out);
    expect(std.mem.eql(u8, &long_plaintext, opened.plaintext), "megolm.InboundSession.decrypt");
    exported[5] ^= 0x01;
    var wrong_inbound = try olm.megolm.InboundSession.import(&exported);
    defer wrong_inbound.deinit();
    expect(wrong_inbound.decrypt(group_message, &group_out) == error.AuthenticationFailed, "megolm.InboundSession.decrypt of a wrong MAC");
    std.crypto.secureZero(u8, &exported);

    try out.print("checked the library, on the kernel build {s}: ed25519, x25519, base64, the cipher, the megolm ratchet, and megolm's decryption and its MAC check, passed and failed\n", .{olm.kernelBuildName()});
}

fn checkSasAndPk(out: *std.Io.Writer) !void {
    var seed: [32]u8 = @splat(0x3c);
    seed[31] = 0x81;
    var marked_seed = seed;
    classify(&marked_seed);
    const peer = olm.sas.KeyPair.generateDeterministic(@splat(0x99));

    // SAS: the key pair, the agreed secret, its bytes, each form of MAC
    // and their checks.
    const pair = olm.sas.KeyPair.generateDeterministic(seed);
    var marked_pair = olm.sas.KeyPair.generateDeterministic(marked_seed);
    declassify(&marked_pair.public_key);
    expect(std.mem.eql(u8, &pair.public_key, &marked_pair.public_key), "sas.KeyPair.generateDeterministic");
    var established = try pair.establish(peer.public_key);
    var marked_established = try marked_pair.establish(peer.public_key);
    const info = "MATRIX_KEY_VERIFICATION_SAS|@alice:example.org|ALICEDEVICE|@bob:example.org|BOBDEVICE|txn";
    var sas_bytes: [40]u8 = undefined;
    established.generateBytes(info, &sas_bytes);
    var marked_sas_bytes: [40]u8 = undefined;
    marked_established.generateBytes(info, &marked_sas_bytes);
    declassify(&marked_sas_bytes);
    expect(std.mem.eql(u8, &sas_bytes, &marked_sas_bytes), "sas.Established.generateBytes");
    for (std.enums.values(olm.sas.MacMethod)) |method| {
        const mac = established.calculateMacBase64("ed25519:ALICEDEVICE", info, method);
        var marked_mac = marked_established.calculateMacBase64("ed25519:ALICEDEVICE", info, method);
        declassify(&marked_mac);
        expect(std.mem.eql(u8, &mac, &marked_mac), "sas.Established.calculateMacBase64");
        expect(if (marked_established.verifyMacBase64("ed25519:ALICEDEVICE", info, method, &mac)) |_| true else |_| false, "sas.Established.verifyMacBase64");
    }
    var raw_mac = established.calculateMac("input", info);
    expect(if (marked_established.verifyMac("input", info, raw_mac)) |_| true else |_| false, "sas.Established.verifyMac");
    var wrong_raw_mac = raw_mac;
    wrong_raw_mac[0] ^= 0x01;
    expect(marked_established.verifyMac("input", info, wrong_raw_mac) == error.AuthenticationFailed, "sas.Established.verifyMac of a wrong MAC");
    var wrong_base64_mac = established.calculateMacBase64("ed25519:ALICEDEVICE", info, .hkdf_hmac_sha256_v2);
    wrong_base64_mac[0] = if (wrong_base64_mac[0] == 'A') 'B' else 'A';
    expect(marked_established.verifyMacBase64("ed25519:ALICEDEVICE", info, .hkdf_hmac_sha256_v2, &wrong_base64_mac) == error.AuthenticationFailed, "sas.Established.verifyMacBase64 of a wrong MAC");
    var marked_raw_mac = raw_mac;
    classify(&marked_raw_mac);
    var legacy = olm.sas.encodeMacInPlace(marked_raw_mac);
    declassify(&legacy);
    expect(std.mem.eql(u8, &olm.sas.encodeMacInPlace(raw_mac), &legacy), "sas.encodeMacInPlace");
    established.deinit();
    marked_established.deinit();
    std.crypto.secureZero(u8, &raw_mac);

    // PK: a recipient's key pair from a marked secret key, an encryption
    // from a marked ephemeral key and plaintext, its decryption, a pickle
    // and its reading, and a signature from a marked seed.
    const decryption = olm.pk.Decryption.fromSecretKey(seed);
    var marked_decryption = olm.pk.Decryption.fromSecretKey(marked_seed);
    var marked_public = marked_decryption.key_pair.public_key;
    declassify(&marked_public);
    expect(std.mem.eql(u8, &decryption.key_pair.public_key, &marked_public), "pk.Decryption.fromSecretKey");
    const plaintext = "{\"algorithm\":\"m.megolm.v1.aes-sha2\",\"session_key\":\"a room key's secret\"}";
    var marked_plaintext = plaintext.*;
    classify(&marked_plaintext);
    const encryption: olm.pk.Encryption = .init(decryption.key_pair.public_key);
    var ciphertext: [olm.pk.ciphertextLength(plaintext.len)]u8 = undefined;
    const sent = try encryption.encryptDeterministic(plaintext, @splat(0x5d), &ciphertext);
    var marked_ephemeral: [32]u8 = @splat(0x5d);
    classify(&marked_ephemeral);
    var marked_ciphertext: [ciphertext.len]u8 = undefined;
    var marked_sent = try encryption.encryptDeterministic(&marked_plaintext, marked_ephemeral, &marked_ciphertext);
    declassify(&marked_ciphertext);
    declassify(&marked_sent.mac);
    declassify(&marked_sent.ephemeral_key);
    expect(std.mem.eql(u8, &ciphertext, &marked_ciphertext), "pk.Encryption.encryptDeterministic");
    expect(std.mem.eql(u8, &sent.mac, &marked_sent.mac) and std.mem.eql(u8, &sent.ephemeral_key, &marked_sent.ephemeral_key), "pk.Encryption.encryptDeterministic");
    var decrypted: [ciphertext.len]u8 = undefined;
    const opened = try marked_decryption.decrypt(sent, &decrypted);
    declassify(&decrypted);
    expect(std.mem.eql(u8, plaintext, opened), "pk.Decryption.decrypt");
    var spoiled = sent;
    spoiled.mac[0] ^= 1;
    expect(marked_decryption.decrypt(spoiled, &decrypted) == error.AuthenticationFailed, "pk.Decryption.decrypt of a wrong MAC");
    var pickle_buffer: [olm.pk.Decryption.pickled_length]u8 = undefined;
    var marked_pickle_buffer: [olm.pk.Decryption.pickled_length]u8 = undefined;
    const pickled = try decryption.pickle("pickle key", &pickle_buffer);
    const marked_pickled = try marked_decryption.pickle("pickle key", &marked_pickle_buffer);
    declassify(&marked_pickle_buffer);
    expect(std.mem.eql(u8, pickled, marked_pickled), "pk.Decryption.pickle");
    // The raw pickle is read with its secret key marked. Its version and
    // public key are no secret, and neither is whether a sealed pickle
    // opens, which src/pickle.zig decides for every pickle alike; so the
    // sealed pickle is opened under an unmarked key.
    var marked_raw: [olm.pk.Decryption.raw_pickle_length]u8 = undefined;
    var raw_writer: olm.pickle.Writer = .fixed(&marked_raw);
    marked_decryption.writePickle(&raw_writer);
    declassify(marked_raw[0 .. 4 + olm.pk.public_length]);
    var raw_reader: olm.pickle.Reader = .fixed(&marked_raw);
    var marked_restored = try olm.pk.Decryption.readPickle(&raw_reader);
    declassify(&marked_restored);
    expect(std.mem.eql(u8, std.mem.asBytes(&decryption), std.mem.asBytes(&marked_restored)), "pk.Decryption.readPickle");
    var restored = try olm.pk.Decryption.unpickle("pickle key", &pickle_buffer);
    expect(std.mem.eql(u8, std.mem.asBytes(&decryption), std.mem.asBytes(&restored)), "pk.Decryption.unpickle");
    std.crypto.secureZero(u8, &marked_raw);
    marked_decryption.deinit();
    marked_restored.deinit();
    restored.deinit();

    const signing = olm.pk.Signing.fromSeed(seed);
    var marked_signing = olm.pk.Signing.fromSeed(marked_seed);
    var marked_signing_public = marked_signing.publicKey();
    declassify(&marked_signing_public);
    expect(std.mem.eql(u8, &signing.publicKey(), &marked_signing_public), "pk.Signing.fromSeed");
    var marked_signature = marked_signing.sign("a cross-signing key");
    declassify(&marked_signature);
    expect(std.mem.eql(u8, &signing.sign("a cross-signing key"), &marked_signature), "pk.Signing.sign");
    marked_signing.deinit();

    try out.print("checked sas and pk, on the kernel build {s}: the key pair, bytes, MACs and their checks; encryption, decryption, pickles and signing\n", .{olm.kernelBuildName()});
}

fn checkVodozemacParts(out: *std.Io.Writer) !void {
    const seed: [32]u8 = @splat(0x3c);
    var marked_seed = seed;
    classify(&marked_seed);

    // The whole MAC of version 2, and the check of either length.
    const data = "a message of version 2";
    var keys = olm.cipher.Keys.derive(&seed, olm.cipher.info.megolm);
    defer keys.deinit();
    var marked_keys = olm.cipher.Keys.derive(&marked_seed, olm.cipher.info.megolm);
    defer marked_keys.deinit();
    const mac = keys.authenticateFull(data);
    var marked_mac = marked_keys.authenticateFull(data);
    declassify(&marked_mac);
    expect(std.mem.eql(u8, &mac, &marked_mac), "cipher.Keys.authenticateFull");
    var wrong_mac = mac;
    wrong_mac[0] ^= 0x01;
    for ([_]usize{ olm.cipher.mac_length, olm.cipher.full_mac_length }) |length| {
        var is_authentic = marked_keys.isAuthenticOfLength(data, mac[0..length]);
        declassify(&is_authentic);
        expect(is_authentic, "cipher.Keys.isAuthenticOfLength");
        is_authentic = marked_keys.isAuthenticOfLength(data, wrong_mac[0..length]);
        declassify(&is_authentic);
        expect(!is_authentic, "cipher.Keys.isAuthenticOfLength of a wrong MAC");
    }

    // Two copies of a group session, whose ratchets are secret: ordered,
    // merged, and one moved on.
    var parts: [olm.megolm.Ratchet.length]u8 = undefined;
    for (&parts, 0..) |*b, i| b.* = @truncate(i *% 29);
    classify(&parts);
    const ratchet: olm.megolm.Ratchet = .init(&parts, 3);
    const earlier: olm.megolm.InboundSession = .{
        .initial_ratchet = ratchet,
        .latest_ratchet = ratchet,
        .signing_key = @splat(0x11),
        .is_verified = false,
        .verifying_key = null,
        .version = .v1,
    };
    var later = earlier;
    later.advanceTo(300);
    expect(earlier.order(&later) == .lt, "megolm.InboundSession.order");
    var merged = earlier.merge(&later).?;
    expect(merged.firstKnownIndex() == 3, "megolm.InboundSession.merge");
    merged.deinit();
    later.deinit();
    std.crypto.secureZero(u8, &parts);

    // A dehydrated device: an account of marked keys, sealed under a
    // marked key.
    var account_seed: [olm.Account.seed_length]u8 = @splat(0x42);
    const key_seeds = [_][olm.Account.key_seed_length]u8{ @splat(1), @splat(2) };
    var account: olm.Account = .generateDeterministic(account_seed);
    defer account.deinit();
    account.generateOneTimeKeysDeterministic(&key_seeds);
    account.generateFallbackKeyDeterministic(@splat(3));
    classify(&account_seed);
    var marked_key_seeds = key_seeds;
    classify(&marked_key_seeds);
    var fallback_seed: [olm.Account.key_seed_length]u8 = @splat(3);
    classify(&fallback_seed);
    var marked_account: olm.Account = .generateDeterministic(account_seed);
    defer marked_account.deinit();
    marked_account.generateOneTimeKeysDeterministic(&marked_key_seeds);
    marked_account.generateFallbackKeyDeterministic(fallback_seed);
    const dehydration_key: [olm.Account.dehydration_key_length]u8 = @splat(0x24);
    var marked_dehydration_key = dehydration_key;
    classify(&marked_dehydration_key);
    const nonce: [olm.Account.dehydration_nonce_length]u8 = @splat(0x07);
    var buffer: [1024]u8 = undefined;
    var marked_buffer: [1024]u8 = undefined;
    const dehydrated = try account.dehydrateDeterministic(&dehydration_key, nonce, &buffer);
    const marked_dehydrated = try marked_account.dehydrateDeterministic(&marked_dehydration_key, nonce, &marked_buffer);
    declassify(&marked_buffer);
    expect(std.mem.eql(u8, dehydrated.ciphertext, marked_dehydrated.ciphertext), "Account.dehydrateDeterministic");

    // ECIES: the side that scans opens a channel from a marked ephemeral
    // key, and the side that shows its key from a marked key pair; each
    // gives the check code and encrypts a message.
    const plaintext = "a message over the secure channel";
    const shown = olm.ecies.KeyPair.generateDeterministic(@splat(0x55));
    var outbound = try olm.ecies.Channel.initOutboundDeterministic(seed, shown.public_key, .{});
    defer outbound.deinit();
    var marked_outbound = try olm.ecies.Channel.initOutboundDeterministic(marked_seed, shown.public_key, .{});
    defer marked_outbound.deinit();
    var marked_code = marked_outbound.checkCode();
    declassify(&marked_code);
    expect(std.meta.eql(outbound.checkCode(), marked_code), "ecies.Channel.initOutboundDeterministic");
    const sealed = try outbound.encrypt(plaintext, &buffer);
    const marked_sealed = try marked_outbound.encrypt(plaintext, &marked_buffer);
    declassify(&marked_buffer);
    expect(std.mem.eql(u8, sealed, marked_sealed), "ecies.Channel.encrypt");
    var pair = shown;
    var marked_pair = shown;
    classify(&marked_pair.secret_key.?);
    var inbound = try olm.ecies.Channel.initInbound(&pair, outbound.publicKey(), .{});
    defer inbound.deinit();
    var marked_inbound = try olm.ecies.Channel.initInbound(&marked_pair, outbound.publicKey(), .{});
    defer marked_inbound.deinit();
    const reply = try inbound.encrypt(plaintext, &buffer);
    const marked_reply = try marked_inbound.encrypt(plaintext, &marked_buffer);
    declassify(&marked_buffer);
    expect(std.mem.eql(u8, reply, marked_reply), "ecies.Channel.initInbound");

    // HPKE: the sender's channel from a marked seed, and the recipient's
    // from a marked key pair; each seals a message.
    const recipient = olm.hpke.KeyPair.generateDeterministic(@splat(0x66));
    var sender = try olm.hpke.Channel.initSenderDeterministic(seed, recipient.public_key, .{});
    defer sender.deinit();
    var marked_sender = try olm.hpke.Channel.initSenderDeterministic(marked_seed, recipient.public_key, .{});
    defer marked_sender.deinit();
    const sent = try sender.seal(plaintext, "", &buffer);
    const marked_sent = try marked_sender.seal(plaintext, "", &marked_buffer);
    declassify(&marked_buffer);
    expect(std.mem.eql(u8, sent, marked_sent), "hpke.Channel.initSenderDeterministic");
    var recipient_pair = recipient;
    var marked_recipient_pair = recipient;
    classify(&marked_recipient_pair.secret_key.?);
    const response_nonce: [olm.hpke.response_nonce_length]u8 = @splat(0x09);
    var receiving = try olm.hpke.Channel.initRecipientDeterministic(response_nonce, &recipient_pair, sender.encapsulated_key, .{});
    defer receiving.deinit();
    var marked_receiving = try olm.hpke.Channel.initRecipientDeterministic(response_nonce, &marked_recipient_pair, sender.encapsulated_key, .{});
    defer marked_receiving.deinit();
    var marked_receiving_code = marked_receiving.checkCode();
    declassify(&marked_receiving_code);
    expect(std.meta.eql(receiving.checkCode(), marked_receiving_code), "hpke.Channel.initRecipientDeterministic");
    const answer = try receiving.seal(plaintext, "", &buffer);
    const marked_answer = try marked_receiving.seal(plaintext, "", &marked_buffer);
    declassify(&marked_buffer);
    expect(std.mem.eql(u8, answer, marked_answer), "hpke.Channel.seal");

    // A ratchet in vodozemac's JSON pickle, written from marked bytes and
    // read back from that JSON, whose digits stay marked. How many digits
    // each byte has is no secret: the JSON's length shows it.
    for (&parts, 0..) |*b, i| b.* = @truncate(i *% 29);
    var marked_parts = parts;
    classify(&marked_parts);
    var plain_ratchet: olm.megolm.Ratchet = .init(&parts, 7);
    defer plain_ratchet.deinit();
    var marked_ratchet: olm.megolm.Ratchet = .init(&marked_parts, 7);
    defer marked_ratchet.deinit();
    var json: std.Io.Writer = .fixed(&buffer);
    try std.json.Stringify.value(plain_ratchet.jsonPickle(), .{}, &json);
    var marked_json: std.Io.Writer = .fixed(&marked_buffer);
    try std.json.Stringify.value(marked_ratchet.jsonPickle(), .{}, &marked_json);
    var nesting: [512]u8 = undefined;
    var nesting_allocator: std.heap.FixedBufferAllocator = .init(&nesting);
    var read = try std.json.parseFromSliceLeaky(olm.megolm.Ratchet.JsonPickle, nesting_allocator.allocator(), marked_json.buffered(), .{});
    declassify(&read);
    expect(std.mem.eql(u8, &read.inner.bytes, &parts), "a byte array read from vodozemac's JSON");
    std.crypto.secureZero(u8, &read.inner.bytes);
    declassify(&marked_buffer);
    expect(std.mem.eql(u8, json.buffered(), marked_json.buffered()), "a byte array written as vodozemac's JSON");
    std.crypto.secureZero(u8, &parts);
    std.crypto.secureZero(u8, &marked_parts);

    try out.print("checked what vodozemac adds, on the kernel build {s}: the whole MAC, ordering and merging, dehydration, ECIES's and HPKE's channels, and byte arrays in JSON\n", .{olm.kernelBuildName()});
}
