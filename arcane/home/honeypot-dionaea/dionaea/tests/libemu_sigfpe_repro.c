/*
 * #4013: the inputs that killed dionaea with SIGFPE through libemu.
 *
 * Every case runs in a forked child so an unpatched libemu reports which one
 * died instead of taking the harness with it. Exit status: 0 when no case
 * crashed, 1 otherwise (so the image build fails on a libemu that still
 * does).
 *
 *   gcc -I<libemu>/include -o repro libemu_sigfpe_repro.c -lemu
 *
 * Case 1 is exactly what dionaea's filter_emu does with a chunk that is one
 * 0xe8 byte: emu_shellcode_test(e, data, size); a chunk of 65537, 131073, ...
 * bytes reaches it the same way, through the uint16_t size. Cases 2 and 3 are
 * guest IDIV of INT_MIN by -1, which overflows the host's own divide.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <emu/emu.h>
#include <emu/emu_cpu.h>
#include <emu/emu_memory.h>
#include <emu/emu_shellcode.h>

static void shellcode_chunk(uint8_t first, uint16_t size)
{
	uint8_t data[64];
	memset(data, 0, sizeof data);
	data[0] = first;
	struct emu *e = emu_new();
	emu_shellcode_test(e, data, size);
	emu_free(e);
}

static void guest_code(const uint8_t *code, uint32_t len, int steps)
{
	struct emu *e = emu_new();
	struct emu_cpu *c = emu_cpu_get(e);
	emu_memory_write_block(emu_memory_get(e), 0x1000, code, len);
	emu_cpu_eip_set(c, 0x1000);
	for (int i = 0; i < steps; i++) {
		if (emu_cpu_parse(c) != 0 || emu_cpu_step(c) != 0)
			break;
	}
	emu_free(e);
}

static int run_case(const char *name, void (*fn)(void))
{
	pid_t pid = fork();
	if (pid == 0) {
		fn();
		_exit(0);
	}
	int status = 0;
	waitpid(pid, &status, 0);
	if (WIFSIGNALED(status)) {
		printf("FAIL %-34s killed by signal %d\n", name, WTERMSIG(status));
		return 1;
	}
	printf("ok   %-34s survived\n", name);
	return 0;
}

static void case_one_byte_chunk(void)  { shellcode_chunk(0xe8, 1); }
static void case_idiv_64_by_32(void)
{
	/* mov eax,0; mov edx,0x80000000; mov ecx,-1; idiv ecx */
	const uint8_t code[] = { 0xb8,0,0,0,0, 0xba,0,0,0,0x80, 0xb9,0xff,0xff,0xff,0xff, 0xf7,0xf9 };
	guest_code(code, sizeof code, 4);
}
static void case_idiv_32_by_16(void)
{
	/* mov ax,0; mov dx,0x8000; mov cx,-1; idiv cx */
	const uint8_t code[] = { 0x66,0xb8,0,0, 0x66,0xba,0,0x80, 0x66,0xb9,0xff,0xff, 0x66,0xf7,0xf9 };
	guest_code(code, sizeof code, 4);
}

int main(void)
{
	int failed = 0;
	failed += run_case("emu_shellcode_test, chunk e8 (1 byte)", case_one_byte_chunk);
	failed += run_case("guest idiv 64/32, INT_MIN / -1", case_idiv_64_by_32);
	failed += run_case("guest idiv 32/16, INT_MIN / -1", case_idiv_32_by_16);
	return failed ? 1 : 0;
}
