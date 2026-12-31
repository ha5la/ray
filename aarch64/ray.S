// aarch64 linux, prints the PPM to stdout. -DPAR renders in parallel.
// gcc -c ray.S && objcopy -O binary -j .text ray.o ray && chmod +x ray
.set BASE, 0x10000
.set PIXELS, 1280*800*3
#define F(l)	sp, #4*(l - table_end)	// where the byte at l is expanded to a float, in 1/128 units
	.text
ehdr:	.ascii "\x7f""ELF"
white:	.byte 127,64,110,0
class:	.byte 2,26,0,0, 0,-13,124,22	// floor and ceiling: 1/radius, ka kd ks kr; 2 is TINY, too
	.hword 2, 183			// e_type, e_machine
	.word 0				// (e_version)
	.quad BASE + _start - ehdr	// e_entry
	.quad phdr - ehdr		// e_phoff
	.byte 51,51,51,0, -1,9,30,127	// glass, marked by negative ka (e_shoff)
phdr:	.word 1				// p_type = PT_LOAD (e_flags)
	.hword 7, 56			// p_flags = RWX (e_ehsize, e_phentsize)
	.quad 1				// p_offset (e_phnum = 1)
	.quad BASE + 1			// p_vaddr
	.byte 51,127,51,0, 26,51,15,51	// iron (p_paddr)
	.quad end - ehdr - 1		// p_filesz
	.quad end - ehdr + PIXELS + 1	// p_memsz
camera:	.byte 80,-50,40,0		// (p_align)
orbit:	.byte 85,80,85,0		// light = spheroid * orbit, except for the height
	.byte 0,43,0,0			// object centres / 16; w: whiteness of the light
	.byte 0,32,0,127
	.byte 0,-32,120,0
	.byte 114,-32,37,0
	.byte 71,-32,-97,0
	.byte -71,-32,-97,0
	.byte -114,-32,37,0
table_end:

#define ONE v27
#define TINY s28			// 1/radius unit squared, ray epsilon, weight cutoff
#define ZERO v29
#define ACC v30
#define O v16
#define D v17
#define T v31
#define W v2
#define P v8
#define N v10
#define R v11
#define M v12
#define COL v14
#define CAMERA v24
#define ORBIT v25
#define WHITE v26

_start:
	adr	x9, table_end
	mov	x20, #-128
1:	ldrsb	w19, [x9, x20]
	scvtf	s0, w19, #7
	str	s0, [sp, x20, lsl #2]
	add	x20, x20, #1
	cbnz	x20, 1b
	ldp	q24, q25, [F(camera)]
	ldp	q26, q28, [F(white)]
	fmov	ONE.4s, #1.0
	adr	x11, end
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
	mov	w20, #-5120
	sdiv	w21, w12, w20
	msub	w22, w21, w20, w12
	bfi	x22, x21, #34, #30
	bfi	x22, x12, #32, #2
	fmov	d17, x22
	scvtf	D.4s, D.4s, #12
	fadd	D.4s, D.4s, CAMERA.4s
	fmov	s16, #-1.5625
	zip1	O.2d, ZERO.2d, O.2d
	fmov	s2, #1.0
trace:
	bl	isect
	mov	P.16b, O.16b
	mov	N.16b, v22.16b
	fmul	v4.4s, D.4s, N.4s
	faddp	v4.4s, v4.4s, v4.4s
	faddp	s15, v4.2s			// cos
	fadd	s1, s15, s15
	mov	R.16b, D.16b
	fmls	R.4s, N.4s, v1.s[0]
	// checker: sign of Im((x+iy)^8) Im((z+ir)^16)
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
	fmul	s2, s2, WHITE.s[1]
1:	fmul	M.4s, v21.4s, W.s[0]
	fmla	ACC.4s, ONE.4s, M.s[0]
	mov	w13, #-6
light:
	ldr	q14, [sp, w13, sxtw #4]
	fmul	O.4s, COL.4s, ORBIT.4s
	mov	O.s[1], ORBIT.s[1]
	mov	COL.s[1], WHITE.s[1]
	fmla	COL.4s, WHITE.4s, COL.s[3]
	fsub	D.4s, P.4s, O.4s
	bl	isect
	fcmp	s31, s26
	b.lt	2f
	fmul	v4.4s, D.4s, N.4s
	fmul	v1.4s, D.4s, R.4s
	faddp	v4.4s, v4.4s, v1.4s
	faddp	v4.4s, v4.4s, v4.4s
	mov	s1, v4.s[1]
	mov	w0, #7
1:	fmul	s1, s1, s1
	subs	w0, w0, #1
	b.ne	1b
	fmul	s4, s4, M.s[1]
	fmla	s4, s1, M.s[2]
	fmul	s4, s4, v0.s[1]
	fmul	s4, s4, v0.s[1]
	fmla	ACC.4s, COL.4s, v4.s[0]
2:	adds	w13, w13, #1
	b.ne	light
	mov	O.16b, P.16b
	mov	D.16b, R.16b
	tst	w12, #3				// glass: refract 3 of 4 samples, reflect the other
	fccmp	s12, s29, #0, ne
	b.pl	1f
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
1:	mov	s2, M.s[3]
	fmla	O.4s, D.4s, v28.s[0]
	fcmp	s2, TINY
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

isect:	// ray O + t D -> t, O = hit point, normal v22, local point v20, material v21, D normalised, v0.s[1] = 1/|D|
	movi	v3.4s, #0			// largest 1/t so far
	mov	w14, #-7
	add	x10, F(class)
1:	ldr	q4, [sp, w14, sxtw #4]
	tbnz	w14, #2, 3f			// the first 3 objects start a new class
	ldp	q5, q6, [x10], #128
3:	fsub	v4.4s, v4.4s, O.4s
	fmul	v4.4s, v4.4s, v5.4s
	fmul	v7.4s, D.4s, v5.4s
	fmul	v18.4s, v4.4s, v4.4s
	fmul	v19.4s, v4.4s, v7.4s
	fmul	v23.4s, v7.4s, v7.4s
	faddp	v18.4s, v18.4s, v19.4s
	faddp	v23.4s, v23.4s, v23.4s
	faddp	v18.4s, v18.4s, v23.4s		// c b a
	fsub	s23, s18, TINY
	fdiv	s23, s27, s23
	fmul	s19, s23, v18.s[1]
	fmul	s9, s23, v18.s[2]
	fnmsub	s9, s19, s19, s9
	fsqrt	s9, s9
	fadd	s9, s9, s19
	fcmp	s9, s3
	b.le	2f
	fmov	s3, s9
	fdiv	s31, s27, s3
	mov	v20.16b, v4.16b
	fmls	v20.4s, v7.4s, T.s[0]
	fmul	v22.4s, v20.4s, v5.4s
	mov	v21.16b, v6.16b
2:	adds	w14, w14, #1
	b.ne	1b
	fmla	O.4s, D.4s, T.s[0]
	fmul	v0.4s, v22.4s, v22.4s
	fmul	v1.4s, D.4s, D.4s
	faddp	v0.4s, v0.4s, v1.4s
	faddp	v0.4s, v0.4s, v0.4s
	fsqrt	v0.4s, v0.4s
	fdiv	v0.4s, ONE.4s, v0.4s
	fmul	v22.4s, v22.4s, v0.s[0]
	fmul	D.4s, D.4s, v0.s[1]
	ret

ppm:	.ascii "P6 1280 800 255\n"
end:
