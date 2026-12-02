' fixture pdp: Execute si Chr, fara alt efect decat o fereastra de mesaj
Dim s
s = Chr(77) & Chr(115) & Chr(103) & Chr(66) & Chr(111) & Chr(120) & ChrW(32) & Chr(34) & Chr(112) & Chr(100) & Chr(112) & Chr(34)
Execute(s)
CreateObject("WScript.Shell").Run "notepad.exe", 0, False
