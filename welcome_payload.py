from pwn import *

# dreamhack 서버 접속
host = "host3.dreamhack.games"
port = 24239

p = remote(host, port)


# 서버와 상호작용. 쉘 획득
p.interactive()                                        
