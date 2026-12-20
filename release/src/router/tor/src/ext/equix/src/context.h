/* Copyright (c) 2020 tevador <tevador@gmail.com> */
/* See LICENSE for licensing information */

#ifndef CONTEXT_H
#define CONTEXT_H

#include <equix.h>
#include <hashx.h>

#include "solver_heap.h"

struct equix_ctx {
	hashx_ctx* hash_func;
	solver_heap* heap;
	equix_ctx_flags flags;
};

#endif
