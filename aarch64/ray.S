// aarch64 linux, prints the PPM to stdout. -DPAR renders in parallel.
// gcc -c ray.S && objcopy -O binary -j .text ray.o ray && chmod +x ray
.set BASE, 0x10000
.set PIXELS, 1280*800*3
	.text
ehdr:	.ascii "\x7f""ELF"
consts:	.float 0.05, 0.6666667, 0.1	// epsilon = weight cutoff, light/spheroid orbit, colour scale
	.hword 2, 183			// e_type, e_machine
near1:	.float 0.999			// (e_version)
	.quad BASE + _start - ehdr	// e_entry
	.quad phdr - ehdr		// e_phoff
class:	.byte 51,127,51,0, 26,51,13,51	// iron: 1/radius, ka kd ks kr (e_shoff)
phdr:	.word 1				// p_type = PT_LOAD (e_flags)
	.hword 7, 56			// p_flags = RWX (e_ehsize, e_phentsize)
	.quad 1				// p_offset (e_phnum = 1)
	.quad BASE + 1			// p_vaddr
	.byte 51,51,51,0, 0,13,51,127	// glass (p_paddr)
	.quad end - ehdr - 1		// p_filesz
	.quad end - ehdr + PIXELS + 1	// p_memsz
	.byte 0,26,0,0, 0,-13,102,26	// floor and ceiling (p_align)

#define O v16
#define D v17
#define T v3
#define W v2
#define P v8
#define N v10
#define R v11
#define M v12
#define HALF v25
#define TEN v26
#define ONE v27
#define NEAR1 s28
#define ZERO v29
#define ACC v30
#define C v31

_start:
	adr	x9, class
	adr	x15, objs
	adr	x11, end
	ldr	q31, consts
	ldr	NEAR1, near1
	fmov	s25, #0.5
	fmov	s26, #10.0
	fmov	v27.4s, #1.0
	sub	w12, w12, #1000, lsl #12
#ifdef PAR
	mov	w8, #220		// chain of 5 processes sharing memory, each rendering every 5th pixel
1:	mov	x0, #0x111		// CLONE_VM | SIGCHLD
	svc	#0
	cbnz	x0, 1f
	add	w17, w17, #1
	tbz	w17, #2, 1b
1:	add	w12, w12, w17, lsl #2
	add	w0, w17, w17, lsl #1
	add	x11, x11, x0
#endif
sample:
	add	w12, w12, #1
	mov	w20, #5120
	sdiv	w21, w12, w20
	msub	w22, w21, w20, w12
	add	w22, w22, #2560
	mov	w23, #-1600
	sub	w23, w23, w21, lsl #2
	bfxil	w23, w12, #0, #2
	fmov	s17, w22
	mov	D.s[1], w23
	lsr	w20, w20, #2
	mov	D.s[2], w20
	scvtf	D.4s, D.4s
	fmov	s16, #-25.0
	zip1	O.2d, ZERO.2d, O.2d
	fmov	s2, #1.0
trace:
	bl	norm
	bl	isect
	fmla	O.4s, D.4s, T.s[0]
	mov	P.16b, O.16b
	mov	R.16b, D.16b
	mov	w16, w7
	mov	D.16b, v22.16b
	bl	norm
	mov	N.16b, D.16b
	fmul	v4.4s, R.4s, N.4s
	faddp	v4.4s, v4.4s, v4.4s
	faddp	s15, v4.2s			// cos
	fadd	s1, s15, s15
	fmls	R.4s, N.4s, v1.s[0]
	// checker
	uzp1	v0.4s, v20.4s, v20.4s		// x z
	uzp2	v1.4s, v20.4s, v20.4s		// y r
	fmul	v4.4s, v20.4s, v20.4s
	faddp	s4, v4.2s
	fsqrt	s4, s4
	mov	v1.s[1], v4.s[0]
	mov	w0, #3
1:	fmul	v4.2s, v0.2s, v1.2s
	fmul	v0.2s, v0.2s, v0.2s
	fmls	v0.2s, v1.2s, v1.2s
	fadd	v1.2s, v4.2s, v4.2s
	subs	w0, w0, #1
	b.ne	1b
	fmul	s1, s1, v1.s[1]
	fmul	s1, s1, v0.s[1]
	fcmp	s1, #0.0
	b.pl	1f
	fmul	s2, s2, s25
1:
	sxtl2	M.4s, v21.8h
	scvtf	M.4s, M.4s, #7
	dup	v13.4s, M.s[0]
	mov	w13, #5
light:
	ldr	s16, [x15, w13, uxtw #2]
	sxtl	O.8h, O.8b
	sxtl	O.4s, O.4h
	scvtf	O.4s, O.4s, #3
	fmul	O.4s, O.4s, C.s[1]
	mov	O.s[1], TEN.s[0]
	fmul	v14.4s, O.4s, C.s[2]
	mov	v14.s[1], HALF.s[0]
	cmp	w13, #5
	b.ne	1f
	mov	v14.16b, ONE.16b
1:	fsub	D.4s, P.4s, O.4s
	bl	isect
	fcmp	s3, NEAR1
	b.lt	2f
	bl	norm
	fmul	v4.4s, D.4s, N.4s
	fmul	v1.4s, D.4s, R.4s
	faddp	v4.4s, v4.4s, v1.4s
	faddp	v4.4s, v4.4s, v4.4s
	mov	s1, v4.s[1]
	fmin	s1, s1, s29
	mov	w0, #7
1:	fmul	s1, s1, s1
	subs	w0, w0, #1
	b.ne	1b
	fmul	s4, s4, M.s[1]
	fmla	s4, s1, M.s[2]
	fmul	s0, s0, s26			// 200/r^2 + 5/r = j(2j + .5), j = 10/r
	fmul	s4, s4, s0
	fadd	s0, s0, s0
	fadd	s0, s0, s25
	fmul	s4, s4, s0
	fmla	v13.4s, v14.4s, v4.s[0]
2:	subs	w13, w13, #1
	b.pl	light
	fmla	ACC.4s, v13.4s, W.s[0]
	mov	O.16b, P.16b
	mov	D.16b, R.16b
	tst	w12, #3				// glass: refract 3 of 4 samples, reflect the other
	ccmp	w16, #5, #0, ne
	b.ne	1f
	fcmp	s15, #0.0
	fmov	s5, #3.0
	fmov	s6, #-0.75
	fcsel	s5, s5, s6, gt
	fmadd	s5, s15, s15, s5
	fsqrt	s5, s5
	fneg	s6, s5
	fcsel	s5, s5, s6, gt
	fadd	s5, s5, s15
	fmla	D.4s, N.4s, v5.s[0]
1:	fmul	s2, s2, M.s[3]
	fmla	O.4s, D.4s, C.s[0]
	fcmp	s2, s31
	b.gt	trace
	tst	w12, #3
	b.ne	sample
	fcvtzu	ACC.4s, ACC.4s, #6
	uqxtn	ACC.4h, ACC.4s
	uqxtn	ACC.8b, ACC.8h
#ifdef PAR
	str	h30, [x11], #2
	st1	{v30.b}[2], [x11]
	add	x11, x11, #13
	movi	ACC.4s, #0
	add	w12, w12, #16
	tbnz	w12, #31, sample
	mov	x0, #-1
	mov	w8, #260
	svc	#0
	cbnz	w17, 1f
#else
	str	s30, [x11], #3
	movi	ACC.4s, #0
	cbnz	w12, sample
#endif
	mov	w0, #1
	adr	x1, ppm
	sub	x2, x11, x1
	mov	w8, #64
	svc	#0
1:	mov	w0, #0
	mov	w8, #93
	svc	#0

norm:	// D = D/|D|, s0 = 1/|D|
	fmul	v0.4s, D.4s, D.4s
	faddp	v0.4s, v0.4s, v0.4s
	faddp	s0, v0.2s
	fsqrt	s0, s0
	fdiv	s0, s27, s0
	fmul	D.4s, D.4s, v0.s[0]
	ret

isect:	// ray O + t D -> nearest t, normal v22, local point v20, class v21, index w7
	movi	T.16b, #255
	mov	w14, #6
1:	ldr	s4, [x15, w14, uxtw #2]
	sxtl	v4.8h, v4.8b
	sxtl	v4.4s, v4.4h
	mov	w6, v4.s[3]
	scvtf	v4.4s, v4.4s, #3
	ldr	d5, [x9, w6, uxtw #3]
	sxtl	v5.8h, v5.8b
	sxtl	v6.4s, v5.4h
	scvtf	v6.4s, v6.4s, #8
	fsub	v4.4s, v4.4s, O.4s
	fmul	v4.4s, v4.4s, v6.4s
	fmul	v7.4s, D.4s, v6.4s
	fmul	v18.4s, v7.4s, v7.4s
	fmul	v19.4s, v4.4s, v7.4s
	fmul	v23.4s, v4.4s, v4.4s
	faddp	v18.4s, v18.4s, v19.4s
	faddp	v23.4s, v23.4s, v23.4s
	faddp	v18.4s, v18.4s, v23.4s		// a b c
	mov	s19, v18.s[1]
	fmadd	s23, s19, s19, s18
	fmls	s23, s18, v18.s[2]
	fsqrt	s23, s23
	fsub	s24, s19, s23
	fadd	s23, s19, s23
	fdiv	s18, s27, s18
	fmul	s24, s24, s18
	fmul	s23, s23, s18
	umin	v24.2s, v24.2s, v23.2s		// as unsigned ints negatives and NaNs lose
	umin	v24.2s, v24.2s, T.2s
	fcmp	s24, s3
	b.eq	2f
	fmov	s3, s24
	mov	v20.16b, v4.16b
	fmls	v20.4s, v7.4s, T.s[0]
	fmul	v22.4s, v20.4s, v6.4s
	mov	v21.16b, v5.16b
	mov	w7, w14
2:	subs	w14, w14, #1
	b.pl	1b
	ret

objs:	// centre * 8, class offset / 8
	.byte 0,-32,120,0
	.byte 114,-32,37,0
	.byte 71,-32,-97,0
	.byte -71,-32,-97,0
	.byte -114,-32,37,0
	.byte 0,32,0,4
	.byte 0,43,0,7
ppm:	.ascii "P6 1280 800 255\n"
end:
