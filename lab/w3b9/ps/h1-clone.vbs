' h1-clone.vbs - duplicate the stock User template the same way ADUC does.
' Usage: cscript //nologo C:\lab\h1-clone.vbs H1-Generic
Dim name
If WScript.Arguments.Count < 1 Then WScript.Quit 2
name = WScript.Arguments(0)
Set parent = GetObject("LDAP://CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local")
parent.CopyHere "CN=User", "CN=" & name
WScript.Echo "copied"
Set o = GetObject("LDAP://CN=" & name & ",CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local")
o.Put "name", name
o.Put "displayName", name
o.SetInfo
WScript.Echo "renamed"
