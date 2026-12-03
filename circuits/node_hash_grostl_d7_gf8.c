/*
 * Copyright (c) 2026 Jason Crawford
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * node_hash_grostl_d7_gf8.c - fixed-input Grostl node-hash vts with the
 * FAEST v3 degree-7 S-box.  See node_hash_grostl_d7_gf8.h.
 *
 * The construction bodies and IV constants are shared with the frozen /
 * norm vts through node_hash_grostl_gf8_internal.h; this file is the d7
 * instantiation, driving the shared vt macros with the data-path
 * selector = 2.  Same node output as the frozen / norm vts, smaller
 * witness (the d7 round-pair commits only the nst s_tilde bytes, no
 * packed-norm bytes; Grostl has no key schedule).  The software helpers
 * (leaf_hash / inode_hash) are reused unchanged: the node output is
 * identical, so they carry no data-path flag.
 */

#include "node_hash_grostl_d7_gf8.h"
#include "node_hash_grostl_gf8_internal.h"

NH_GROSTL_FIXED_VT(256, 32, "grostl-256-fixed-d7", 128,
                   voleith_node_hash_grostl256_fixed_d7, 2, nh_g256_fixed_d7);
NH_GROSTL_FIXED_VT(512, 64, "grostl-512-fixed-d7", 256,
                   voleith_node_hash_grostl512_fixed_d7, 2, nh_g512_fixed_d7);
NH_GROSTL_FIXED2_VT(256, 32, "grostl-256-fixed128-d7", 128,
                    voleith_node_hash_grostl256_fixed128_d7, 2,
                    nh_g256_fixed2_d7);
NH_GROSTL_FIXED2_VT(512, 64, "grostl-512-fixed256-d7", 256,
                    voleith_node_hash_grostl512_fixed256_d7, 2,
                    nh_g512_fixed2_d7);
