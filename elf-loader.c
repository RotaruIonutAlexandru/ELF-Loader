// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>
#include <stdint.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	void *elf_contents = map_elf(filename);
	unsigned char *buffer = (unsigned char *)elf_contents;

	if (buffer[0] != 0x7f || buffer[1] != 'E' || buffer[2] != 'L' || buffer[3] != 'F') {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}
	if (buffer[4] != 2) {
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}

	Elf64_Ehdr *ehdr = (Elf64_Ehdr *)elf_contents;
	long load_base = 0;
	Elf64_Phdr *phdr_table = (Elf64_Phdr *)((unsigned char *)elf_contents + ehdr->e_phoff);
	long page_size = 4096;
	long phdr_table_size = ehdr->e_phentsize * ehdr->e_phnum;
	Elf64_Addr phdr_virtual_address = 0;
    

	for (int i = 0; i < ehdr->e_phnum; i++) {
		if (phdr_table[i].p_type == PT_PHDR) {
			phdr_virtual_address = phdr_table[i].p_vaddr;
			break;
		}
	}
	if (phdr_virtual_address == 0) {

		for (int i = 0; i < ehdr->e_phnum; i++) {
			if (phdr_table[i].p_type != PT_LOAD)
				continue;

			Elf64_Off segment_offset = phdr_table[i].p_offset;
			Elf64_Off segment_end = segment_offset + phdr_table[i].p_filesz;
			Elf64_Off phdr_end = ehdr->e_phoff + phdr_table_size;

			if (ehdr->e_phoff >= segment_offset && phdr_end <= segment_end) {
				Elf64_Addr offset_in_segment = ehdr->e_phoff - segment_offset;

				phdr_virtual_address = phdr_table[i].p_vaddr + offset_in_segment;
				break;
			}
		}
	}
	if (phdr_virtual_address == 0) {
		fprintf(stderr, "Failed to locate program headers\n");
		exit(1);
	}

	if (ehdr->e_type == ET_DYN) {

		Elf64_Addr min_aligned_vaddr = (Elf64_Addr)-1;
		Elf64_Addr max_aligned_vaddr = 0;

		for (int i = 0; i < ehdr->e_phnum; i++) {
			if (phdr_table[i].p_type != PT_LOAD)
				continue;

			Elf64_Addr segment_virtual_address = phdr_table[i].p_vaddr;
			long segment_memory_size = phdr_table[i].p_memsz;

			Elf64_Addr segment_start = (segment_virtual_address / page_size) * page_size;
			Elf64_Addr segment_end = segment_virtual_address + segment_memory_size;
			Elf64_Addr aligned_end = ((segment_end + page_size - 1) / page_size) * page_size;

			if (segment_start < min_aligned_vaddr)
				min_aligned_vaddr = segment_start;
			if (aligned_end > max_aligned_vaddr)
				max_aligned_vaddr = aligned_end;
		}

		if (min_aligned_vaddr == (Elf64_Addr)-1) {
			fprintf(stderr, "PIE binary missing PT_LOAD segments\n");
			exit(1);
		}

		long span = max_aligned_vaddr - min_aligned_vaddr;

		void *reserved_space = mmap(NULL, span, PROT_NONE,
									MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (reserved_space == MAP_FAILED) {
			perror("mmap pie reserve");
			exit(1);
		}

		load_base = (long)reserved_space - min_aligned_vaddr;


		for (int i = 0; i < ehdr->e_phnum; i++) {
			if (phdr_table[i].p_type == PT_LOAD) {
				Elf64_Addr segment_virtual_address = phdr_table[i].p_vaddr;
				long segment_memory_size = phdr_table[i].p_memsz;
				long segment_file_size = phdr_table[i].p_filesz;
				long segment_file_offset = phdr_table[i].p_offset;

				Elf64_Addr aligned_address = (segment_virtual_address / page_size) * page_size;
				long address_page_offset = segment_virtual_address - aligned_address;
				long map_length = segment_memory_size + address_page_offset;
				long aligned_map_length = (map_length / page_size) * page_size;

				if (map_length % page_size != 0)
					aligned_map_length = aligned_map_length + page_size;

				void *final_address = (void *)(load_base + aligned_address);

				void *mapped = mmap(final_address, aligned_map_length,
									PROT_READ | PROT_WRITE,
									MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
				if (mapped == MAP_FAILED) {
					perror("mmap pie");
					exit(1);
				}

				unsigned char *destination = (unsigned char *)(load_base + segment_virtual_address);
				unsigned char *source = (unsigned char *)elf_contents + segment_file_offset;

				memcpy(destination, source, segment_file_size);

				int final_permissions = 0;

				if (phdr_table[i].p_flags & PF_R)
					final_permissions = final_permissions + PROT_READ;
				if (phdr_table[i].p_flags & PF_W)
					final_permissions = final_permissions + PROT_WRITE;
				if (phdr_table[i].p_flags & PF_X)
					final_permissions = final_permissions + PROT_EXEC;

				mprotect(final_address, aligned_map_length, final_permissions);
			}
		}

	} else {

		for (int i = 0; i < ehdr->e_phnum; i++) {
			if (phdr_table[i].p_type == PT_LOAD) {

				Elf64_Addr segment_virtual_address = phdr_table[i].p_vaddr;
				long segment_memory_size = phdr_table[i].p_memsz;
				long segment_file_size = phdr_table[i].p_filesz;
				long segment_file_offset = phdr_table[i].p_offset;

				Elf64_Addr aligned_address = (segment_virtual_address / page_size) * page_size;
				long address_page_offset = segment_virtual_address - aligned_address;
				long map_length = segment_memory_size + address_page_offset;
				long aligned_map_length = (map_length / page_size) * page_size;

				if (map_length % page_size != 0)
					aligned_map_length = aligned_map_length + page_size;

				void *mapped = mmap((void *)aligned_address, aligned_map_length,
									PROT_READ | PROT_WRITE,
									MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
				if (mapped == MAP_FAILED) {
					perror("mmap segment");
					exit(1);
				}

				unsigned char *destination = (unsigned char *)(segment_virtual_address);
				unsigned char *source = (unsigned char *)elf_contents + segment_file_offset;

				memcpy(destination, source, segment_file_size);

				int final_permissions = 0;

				if (phdr_table[i].p_flags & PF_R)
					final_permissions = final_permissions + PROT_READ;
				if (phdr_table[i].p_flags & PF_W)
					final_permissions = final_permissions + PROT_WRITE;
				if (phdr_table[i].p_flags & PF_X)
					final_permissions = final_permissions + PROT_EXEC;

				mprotect((void *)aligned_address, aligned_map_length, final_permissions);
			}
		}
	}


	long stack_size = 11 * 1048576; // 11 MB
	void *stack_address = mmap(NULL, stack_size, PROT_READ | PROT_WRITE,
							   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (stack_address == MAP_FAILED) {
		perror("mmap stack");
		exit(1);
	}
	long *stack_varf = (long *)((char *)stack_address + stack_size);

	stack_varf = stack_varf - 1;
	*stack_varf = 0;
	stack_varf = stack_varf - 1;
	*stack_varf = 0;

	stack_varf = stack_varf - 2;
	long *adresa_gunoiului = stack_varf;

	stack_varf = stack_varf - 1;
	*stack_varf = (long)adresa_gunoiului;
	stack_varf = stack_varf - 1;
	*stack_varf = 25;

	stack_varf = stack_varf - 1;
	*stack_varf = page_size;
	stack_varf = stack_varf - 1;
	*stack_varf = 6;

	stack_varf = stack_varf - 1;
	*stack_varf = load_base + ehdr->e_entry;
	stack_varf = stack_varf - 1;
	*stack_varf = 9;

	stack_varf = stack_varf - 1;
	*stack_varf = ehdr->e_phnum;
	stack_varf = stack_varf - 1;
	*stack_varf = 5;

	stack_varf = stack_varf - 1;
	*stack_varf = load_base + phdr_virtual_address;
	stack_varf = stack_varf - 1;
	*stack_varf = 3;

	stack_varf = stack_varf - 1;
	*stack_varf = ehdr->e_phentsize;
	stack_varf = stack_varf - 1;
	*stack_varf = 4;

	stack_varf = stack_varf - 1;
	*stack_varf = 0;
	int envc = 0;

	while (envp[envc] != NULL)
		envc++;
	for (int i = envc - 1; i >= 0; i--) {
		stack_varf = stack_varf - 1;
		*stack_varf = (long)(envp[i]);
	}

	stack_varf = stack_varf - 1;
	*stack_varf = 0;
	for (int i = argc - 1; i >= 0; i--) {
		stack_varf = stack_varf - 1;
		*stack_varf = (long)(argv[i]);
	}

	stack_varf = stack_varf - 1;
	*stack_varf = argc;

	void *sp = stack_varf;
	void (*entry)() = (void (*)())(load_base + ehdr->e_entry);

// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
