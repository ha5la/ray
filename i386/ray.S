// i386 linux, needs sse4.1, prints the PPM to stdout.
// gcc -m32 -c ray.S && objcopy -O binary -j .text ray.o ray && chmod +x ray
	.intel_syntax noprefix
#define BASE	0x3f808000	// the return address in isect, as a float, is the shadow threshold
#define W0	41
#define SLOT(n)	ebp-124+16*(n)
#define X(a)	xmmword ptr [a]
#define M	SLOT(0)
#define T	SLOT(1)
#define F(l)	SLOT(2)+4*(l-table)
#define MW	SLOT(12)			// over the expanded " 255" of the ppm header
#define P	X(esi+32)			// esi = iron after isect
#define R	X(esi+48)
#define DN	X(esp)
	.text
ehdr:	.ascii "\x7f""ELF"
	.long 1, 0, BASE
	.word 2, 3
	.long BASE+_start-ehdr, BASE+_start-ehdr, 4
// table[i] = (256 * byte[i] + byte[i-1]) / 24575, expanded to floats at start
.set table, .-3
	.byte 1
s2:	.byte 1, 1, 1			// 1/radius unit squared, also the ray epsilon
lheight: .byte 47
lpos:	.byte -64, -67		// light = spheroid position * lpos
leave:	.byte -10, -12, -10		// (1 - n^2) scaled, n = refractive index
	.word 32, 1		// e_phentsize, e_phnum = enter
pairs:	.byte -68, 20, -43, -59, 42, -58, 68, 21, 0, 70	// spheroid positions = light colours
	.byte 0, 0
ppm:	.ascii "P6 "
half:	.ascii "1280 "
	.ascii "800 255\n"
camera:	.byte 0, 121, -1
class:	.byte -1, -1, 19, -24, -2, -12, 102, 21	// 1/radius, height, ka kd ks kr: floor and ceiling
	.byte -39, -39, -40, -19, -4, 10, 23, 82	// glass
	.byte 39, -39, 95, 20, -28, 49, 16, 38	// iron
table_end:

_start:
	enter	140, 0
	mov	eax, BASE+58
	mov	cl, table_end-table
start1:	mov	edi, -1280*800-1
2:	fild	word ptr [eax+ecx-31]
	fidiv	word ptr [eax+55]
	fstp	dword ptr [F(table)-4+ecx*4]
	loop	2b
	xchg	eax, ecx
	mov	dl, 16
	jmp	out
exit:	mov	al, 1
	dec	ebx
	int	0x80

next:	cmp	byte ptr [MW+15], 0x3f
	ja	trace
miss:	dec	ebx
	jnz	sample
	cvtps2dq xmm7, xmm7
	packssdw xmm7, xmm7
	packuswb xmm7, xmm7
	mov	ecx, esp
	movd	[ecx], xmm7
	push	3
	pop	edx
out:	push	4
	pop	eax
	inc	ebx
	int	0x80
	inc	edi
	jz	exit
	xor	ecx, ecx
	mov	bl, 4
sample:	mov	eax, edi
	cdq
	mov	ch, 1280>>8
	idiv	ecx
	lea	edx, [ebx+edx*4]
	lea	edx, [edx+ecx*2]
	lea	eax, [ebx+eax*4+1600]
	push	W0
	push	eax
	push	ecx
	push	edx
	cvtdq2ps xmm1, [esp]
	add	esp, 16
	movaps	[MW], xmm1
	movups	xmm0, [F(camera)]
trace:	call	isect
	cmp	[T], ecx
	je	miss
	movaps	P, xmm0
	movaps	xmm4, xmm3
	dpps	xmm4, xmm1, 0x7f
	mulps	xmm3, xmm4
	subps	xmm1, xmm3
	subps	xmm1, xmm3
	movaps	R, xmm1
	cmp	[edx+8], ebx
	jg	1f
	jp	1f
	mulps	xmm4, [edx]
	movmskps eax, xmm4
	and	al, 11
	mulps	xmm4, xmm4
	movups	xmm2, [F(leave)+eax*8]
	addps	xmm2, xmm4
	divps	xmm2, xmm4
	sqrtps	xmm2, xmm2
	mulps	xmm2, xmm3
	addps	xmm1, xmm3
	addps	xmm1, xmm2
1:	movaps	DN, xmm1
	fld	dword ptr [M+8]
	fld	dword ptr [M]
	fpatan
	fld	st
	fsin
	fdivr	dword ptr [M+8]
	fld	dword ptr [M+4]
	fpatan
	mov	cl, 7
1:	fadd	st, st
	fxch
	loop	1b
	fsin
	fxch
	fsin
	fmulp
	fstp	dword ptr [T]
	pshufd	xmm2, [MW], 0xff
	mulps	xmm2, [edx+16]
	cmp	byte ptr [T+3], 0xba
	jb	1f
	mulps	xmm2, [F(half)]
1:	movaps	[MW], xmm2
	shufps	xmm2, xmm2, 0xc0
	subps	xmm7, xmm2
	push	ebx
	mov	bl, 7
	xorps	xmm0, xmm0
light:	mulps	xmm0, [F(lpos)]
	movhps	xmm0, qword ptr [F(lheight)]
	movaps	xmm1, xmm0
	subps	xmm1, P
	call	isect
	cmp	[T], eax
	ja	2f
	dpps	xmm3, xmm1, 0x72
	dpps	xmm1, R, 0x74
	mov	cl, 7
1:	mulps	xmm1, xmm1
	loop	1b
	addps	xmm1, xmm3
	dpps	xmm1, [MW], 0x6f
	divps	xmm1, xmm2
	divps	xmm1, xmm2
	movups	xmm2, [F(pairs-2)+ebx*8]
	unpcklps xmm2, [esi]
	mulps	xmm1, xmm2
	addps	xmm7, xmm1
2:	dec	ebx
	movups	xmm0, [F(pairs-2)+ebx*8]
	jnz	light
	pop	ebx
	movaps	xmm0, P
	movaps	xmm1, DN
	mulps	xmm1, [F(s2)]
	subps	xmm0, xmm1
	jmp	next

isect:	// ray -xmm0 + t xmm1 -> T, M = local hit point, edx = class, -xmm0 = hit point
	mov	[T], ecx
	lea	esi, [F(class)]
	push	7
	pop	ecx
1:	movups	xmm2, [F(pairs-2)+ecx*8]
	movaps	xmm3, [esi]
	shufps	xmm2, xmm3, 0xf4
	addps	xmm2, xmm0
	mulps	xmm2, xmm3
	mulps	xmm3, xmm1
	movaps	xmm6, xmm2
	dpps	xmm6, xmm6, 0x7f
	subps	xmm6, [F(s2)]
	movaps	xmm4, xmm3
	divps	xmm4, xmm6
	movaps	xmm5, xmm4
	dpps	xmm5, xmm2, 0x7f
	dpps	xmm4, xmm3, 0x7f
	movaps	xmm6, xmm5
	mulps	xmm6, xmm6
	subps	xmm6, xmm4
	sqrtps	xmm6, xmm6
	addps	xmm5, xmm6
	comiss	xmm5, dword ptr [T]
	jbe	2f
	movaps	[T], xmm5
	divps	xmm3, xmm5
	subps	xmm2, xmm3
	movaps	[M], xmm2
	mov	edx, esi
2:	cmp	[esi], ecx
	jg	3f
	add	esi, 32
3:	loop	1b
	divps	xmm1, [T]
	subps	xmm0, xmm1
	movaps	xmm6, xmm1
	movaps	xmm1, [M]
	mulps	xmm1, [edx]
	call	norm
	movaps	xmm3, xmm1
	movaps	xmm1, xmm6
norm:	// xmm1 /= |xmm1|, xmm2 = |xmm1|
	movaps	xmm2, xmm1
	dpps	xmm2, xmm2, 0x7f
	sqrtps	xmm2, xmm2
	divps	xmm1, xmm2
	pop	eax
	jmp	eax
