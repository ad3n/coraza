// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !purego && !tinygo && !coraza.disabled_operators.validateByteRange

#include "textflag.h"

DATA ·textByteConstants+0(SB)/8, $0x1f1f1f1f1f1f1f1f
DATA ·textByteConstants+8(SB)/8, $0x1f1f1f1f1f1f1f1f
DATA ·textByteConstants+16(SB)/8, $0x0909090909090909
DATA ·textByteConstants+24(SB)/8, $0x0909090909090909
DATA ·textByteConstants+32(SB)/8, $0x0a0a0a0a0a0a0a0a
DATA ·textByteConstants+40(SB)/8, $0x0a0a0a0a0a0a0a0a
DATA ·textByteConstants+48(SB)/8, $0x0d0d0d0d0d0d0d0d
DATA ·textByteConstants+56(SB)/8, $0x0d0d0d0d0d0d0d0d
DATA ·textByteConstants+64(SB)/8, $0x7f7f7f7f7f7f7f7f
DATA ·textByteConstants+72(SB)/8, $0x7f7f7f7f7f7f7f7f
GLOBL ·textByteConstants(SB), RODATA|NOPTR, $80

TEXT ·invalidTextBytes(SB), NOSPLIT, $0-17
	MOVQ data_base+0(FP), SI
	MOVQ data_len+8(FP), CX
	// The last load may overlap the previous block, but ends inside data.
	LEAQ -16(SI)(CX*1), DI
	MOVOU ·textByteConstants+0(SB), X2
	MOVOU ·textByteConstants+16(SB), X3
	MOVOU ·textByteConstants+32(SB), X4
	MOVOU ·textByteConstants+48(SB), X5
	MOVOU ·textByteConstants+64(SB), X9
	PXOR X7, X7

blocks:
	MOVOU (SI), X0
	MOVO X0, X1
	// Saturating subtraction leaves zero for bytes 0 through 31.
	PSUBUSB X2, X1
	PCMPEQB X7, X1
	MOVO X0, X6
	PCMPEQB X3, X6
	MOVO X0, X8
	PCMPEQB X4, X8
	POR X6, X8
	MOVO X0, X6
	PCMPEQB X5, X6
	POR X6, X8
	// Remove TAB, LF and CR from the control mask, then add DEL.
	PANDN X1, X8
	PCMPEQB X9, X0
	POR X0, X8
	PMOVMSKB X8, AX
	TESTL AX, AX
	JNE invalid
	CMPQ SI, DI
	JEQ valid
	ADDQ $16, SI
	CMPQ SI, DI
	CMOVQHI DI, SI
	JMP blocks

invalid:
	MOVB $1, ret+16(FP)
	RET

valid:
	MOVB $0, ret+16(FP)
	RET
