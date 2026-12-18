Set fso = CreateObject("Scripting.FileSystemObject")
d = fso.GetParentFolderName(WScript.ScriptFullName)
WScript.Sleep 2000
CreateObject("WScript.Shell").Run "cmd /c """ & d & "\aiproxy.cmd""", 0, False
